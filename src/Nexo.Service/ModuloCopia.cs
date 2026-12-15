using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Nexo.Ipc;
using Nexo.Modules.Threats.Ransomware;
using Nexo.Reports;
using Nexo.Reports.Model;

namespace Nexo.Service
{
    /// <summary>
    /// Copia versionada (§2ap/§2aq del traspaso). Apagada por omisión: se activa solo en appsettings.json (Nexo:Copia:Activo).
    ///
    /// Por el pipe solo hay TRES métodos: <c>copia.estado</c>, <c>copia.hacer</c> (hacer una instantánea ahora) y <c>copia.descartar</c>
    /// (dar por buena una copia sospechosa, por su id: el destino es siempre el configurado, nunca una ruta que mande el cliente).
    /// No hay método de restaurar a propósito: el servicio corre como SYSTEM y no debe escribir donde le diga un proceso cualquiera;
    /// restaurar lo hace la ventana, con los permisos de la persona (solo necesita leer). Tampoco hay métodos para cambiar el destino
    /// ni las carpetas.
    ///
    /// La carpeta de copias se protege con permisos (solo SYSTEM y Administradores escriben) al crearla, y por eso «descartar» tuvo que
    /// pasar al servicio: la ventana, con los permisos de la persona, ya no puede reescribir la lista de una copia. Si el disco no admite
    /// permisos o no se pudo proteger, la copia se hace igual y el estado lleva <c>aviso_proteccion</c>.
    ///
    /// Un almacén por usuario: las carpetas se agrupan por su dueño y cada grupo va a <see cref="CopiaVersionada.DestinoDeUsuario"/>, que solo
    /// puede leer ese usuario (las carpetas cuyo dueño no es una cuenta de usuario van al almacén de administradores). Estado, «descartar» y
    /// la última copia se responden con el almacén DEL LLAMADOR: nadie ve las copias, las rutas ni los omitidos de otro usuario. El almacén
    /// compartido de antes (<c>&lt;destino&gt;\NexoCopias</c>, legible por todos los Usuarios) se vuelve a proteger como solo de administradores.
    ///
    /// Copiar no cambia nada del usuario, así que no pide aprobación; sí tiene tope de frecuencia (un minuto entre copias) y una
    /// sola a la vez, para que un proceso no pueda saturar el disco. Si el destino (un disco externo) no está conectado, no es un
    /// error: se dice «destino no disponible» y se espera.
    /// </summary>
    public sealed class ModuloCopia : IModuloDelServicio, IAsyncDisposable
    {
        public const int CopiaEnCurso = -32012;
        public const int DemasiadoPronto = -32013;
        public static readonly TimeSpan EntreCopiasMinimo = TimeSpan.FromMinutes(1);

        private readonly Func<(IReadOnlyList<string> Carpetas, IReadOnlyList<CarpetaSinSenuelo> Descartadas)> _carpetas;
        private readonly string _destino;
        private readonly int _versiones;
        private readonly TimeSpan? _cada;
        private readonly IReportWriter _reportes;
        private readonly Func<ConfiguracionDeCopia, DateTimeOffset, CancellationToken, ResultadoDeCopia> _copiar;
        private readonly Func<string, bool> _destinoDisponible;
        private readonly Func<DateTimeOffset> _reloj;
        private readonly Func<TimeSpan, CancellationToken, Task> _esperar;
        private readonly Func<string, string?, string?>? _proteger;   // (carpeta, SID del único lector o null) -> null si quedó protegida, o el motivo
        private readonly Func<string, string?> _duenoDe;              // carpeta de origen -> SID de su dueño, o null si no es una cuenta de usuario
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();
        private readonly SemaphoreSlim _paso = new SemaphoreSlim(1, 1);
        private readonly object _candado = new object();
        private Task? _bucle;
        private Task? _trabajoManual;             // la última copia manual en marcha o terminada (DisposeAsync la espera un poco)
        private DateTimeOffset? _ultimoInicio;
        private DateTimeOffset? _ultimoIntento;
        private readonly Dictionary<string, ResultadoDeCopia> _ultimoPorAlmacen = new(StringComparer.OrdinalIgnoreCase);   // clave del almacén -> su última copia
        private DateTimeOffset? _ultimaCorrecta;
        private string? _motivoDeEspera;
        private string? _avisoDeProteccion;       // por qué la última copia dejó las copias SIN proteger (null = protegidas, o aún no se sabe)
        // Cuántas copias sospechosas hay en cada almacén. Se lee del disco una vez y cuando cambian sus listas (no en cada consulta: la bandeja
        // pregunta cada 5 s). La firma dice con qué estado de las listas se contó; si cambia (p. ej. se descarta una sospecha), se vuelve a contar.
        private readonly Dictionary<string, (string Firma, int? Sospechosas)> _sospechosasPorAlmacen = new(StringComparer.OrdinalIgnoreCase);

        public ModuloCopia(Func<(IReadOnlyList<string>, IReadOnlyList<CarpetaSinSenuelo>)> carpetas, string destino, int versiones, TimeSpan? cada, IReportWriter reportes,
                           Func<ConfiguracionDeCopia, DateTimeOffset, CancellationToken, ResultadoDeCopia>? copiar = null,
                           Func<string, bool>? destinoDisponible = null, Func<DateTimeOffset>? reloj = null, Func<TimeSpan, CancellationToken, Task>? esperar = null,
                           Func<string, string?, string?>? proteger = null, bool protegerPorOmision = true, Func<string, string?>? duenoDe = null)
        {
            _carpetas = carpetas;
            _destino = destino;
            _versiones = Math.Max(1, versiones);
            _cada = cada;
            _reportes = reportes;
            _copiar = copiar ?? ((c, t, ct) => CopiaVersionada.Copiar(c, t, ct));
            _destinoDisponible = destinoDisponible ?? DestinoDisponiblePorOmision;
            _reloj = reloj ?? (() => DateTimeOffset.Now);
            _esperar = esperar ?? ((t, ct) => Task.Delay(t, ct));
            // En Windows, por omisión se protege la carpeta con permisos NTFS; las pruebas portables pasan su propio gancho (o protegerPorOmision: false).
            _proteger = proteger ?? (protegerPorOmision && OperatingSystem.IsWindows() ? ProtegerEnWindows : null);
            _duenoDe = duenoDe ?? DuenoPorOmision;
        }

        private static string? ProtegerEnWindows(string carpeta, string? lector)
            => Nexo.Modules.Threats.Windows.ProteccionDeCopiaWindows.Proteger(carpeta, lector is null ? null : new SecurityIdentifier(lector));

        /// <summary>
        /// El SID del dueño de la carpeta si es una cuenta de usuario (Documentos de cada perfil es de su usuario). Si el dueño es un grupo o una
        /// cuenta del sistema (Administradores, SYSTEM, TrustedInstaller), o no se puede leer, null: esa carpeta va al almacén de administradores.
        /// Un usuario normal no puede poner como dueño a OTRO usuario (hace falta un privilegio que no tiene), así que no puede colar su carpeta en
        /// el almacén de otro.
        /// </summary>
        public static string? DuenoPorOmision(string carpeta)
        {
            if (!OperatingSystem.IsWindows()) return null;
            try
            {
                var dueno = new DirectoryInfo(carpeta).GetAccessControl(System.Security.AccessControl.AccessControlSections.Owner)
                                .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                return dueno is not null && dueno.IsAccountSid() ? dueno.Value : null;
            }
            catch (Exception) { return null; }
        }

        /// <summary>
        /// La clave del almacén de quien llama por el pipe (su SID). Sin contexto (copia automática, o una llamada dentro del mismo proceso, como en
        /// las pruebas) se usa la identidad del propio proceso. Si nada sirve, la de administradores.
        /// </summary>
        private static string ClaveDelLlamador()
        {
            string? sid = ContextoDeLlamada.Actual?.Usuario?.Value;
            if (sid is null && OperatingSystem.IsWindows())
            {
                using WindowsIdentity yo = WindowsIdentity.GetCurrent();
                sid = yo.User?.Value;
            }
            return sid ?? CopiaVersionada.ClaveDeAdministradores;
        }

        private string? AlmacenDe(string clave) => CopiaVersionada.DestinoDeUsuario(_destino, clave);

        public IReadOnlyList<string> Metodos { get; } = new[] { "copia.estado", "copia.hacer", "copia.descartar" };

        /// <summary>Perfiles de actividad (§2az): la copia AUTOMÁTICA pregunta aquí antes de arrancar. «Copiar ahora» (a mano) nunca espera.</summary>
        public Nexo.Modules.Cleanup.Perfiles.PuertaDeTareasPesadas Puerta { get; set; } = Nexo.Modules.Cleanup.Perfiles.PuertaDeTareasPesadas.Abierta;

        /// <summary>El destino cuenta como disponible si existe la raíz de su unidad (el disco externo está conectado).</summary>
        public static bool DestinoDisponiblePorOmision(string destino)
        {
            try
            {
                string? raiz = Path.GetPathRoot(Path.GetFullPath(destino));
                return !string.IsNullOrEmpty(raiz) && Directory.Exists(raiz);
            }
            catch { return false; }
        }

        public void Iniciar()
        {
            if (_bucle is not null || _cada is null) return;
            _bucle = Task.Run(() => BucleAsync(_cts.Token));
        }

        private async Task BucleAsync(CancellationToken ct)
        {
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    await VueltaAsync(ct).ConfigureAwait(false);
                    await _esperar(TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { }
        }

        /// <summary>Una vuelta del bucle automático: si toca, el destino está y hace falta, copia. Interno: lo usan las pruebas.</summary>
        internal async Task VueltaAsync(CancellationToken ct)
        {
            if (_cada is null) return;
            DateTimeOffset ahora = _reloj();
            lock (_candado)
            {
                // Se cuenta desde el último INTENTO, no desde la última copia buena: un destino roto no debe reintentarse cada minuto.
                if (_ultimoIntento is { } u && ahora - u < _cada.Value) return;
            }
            // Un juego, un vídeo o la batería posponen el ARRANQUE (con un máximo de espera); una copia ya empezada no se interrumpe.
            if (!Puerta.Permite("copia", ahora)) return;
            // Sin el disco conectado HacerAsync no copia ni cuenta el intento: en cuanto se conecte, copia.
            try { await HacerAsync(automatica: true, ct).ConfigureAwait(false); }
            catch (ErrorDeComando) { /* ya hay una en curso: la siguiente vuelta lo verá */ }
            finally { Puerta.Terminada("copia"); }
        }

        public async Task<object?> ManejarAsync(string metodo, JsonElement? p, CancellationToken ct)
        {
            switch (metodo)
            {
                case "copia.estado":
                    return Estado();
                case "copia.hacer":
                    return await HacerAsync(automatica: false, ct).ConfigureAwait(false);
                case "copia.descartar":
                    return await DescartarAsync(p, ct).ConfigureAwait(false);
                default:
                    throw new ErrorDeComando(CodigoDeError.MetodoDesconocido, "metodo desconocido");
            }
        }

        /// <summary>
        /// La persona revisó una copia sospechosa y la da por buena. Solo recibe el id (texto de la forma 20261112T201222Z, con sufijo opcional
        /// «-N»): el destino es el configurado, así que no se puede apuntar el servicio (SYSTEM) a otra ruta. No espera a una copia en curso:
        /// se turna con ella para no reescribir una lista mientras se podan.
        /// </summary>
        private async Task<object> DescartarAsync(JsonElement? p, CancellationToken ct)
        {
            string? id = null;
            if (p is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty("id", out JsonElement v) && v.ValueKind == JsonValueKind.String) id = v.GetString();
            if (string.IsNullOrEmpty(id) || id.Length > 40 || !id.All(ch => char.IsAsciiLetterOrDigit(ch) || ch == '-'))
                throw new ErrorDeComando(CodigoDeError.ParametrosInvalidos, "falta el id de la copia (solo letras, números y guion)");
            if (!await _paso.WaitAsync(0, ct).ConfigureAwait(false))
                throw new ErrorDeComando(CopiaEnCurso, "ya hay una copia en marcha: espera a que termine");
            try
            {
                if (!_destinoDisponible(_destino)) return new { exito = false, error = "El destino no está disponible. ¿Está conectado el disco externo?" };
                // Solo en el almacén de quien llama: no se puede dar por buena (y dejar podar) una copia de otro usuario.
                string? almacen = AlmacenDe(ClaveDelLlamador());
                if (almacen is null) return new { exito = false, error = "No hay copias tuyas en este destino." };
                (bool ok, string? error) = await Task.Run(() => CopiaVersionada.DescartarSospecha(almacen, id), ct).ConfigureAwait(false);
                if (ok) RecontarSospechosas(almacen);
                return new { exito = ok, error };
            }
            finally { _paso.Release(); }
        }

        private async Task<object> HacerAsync(bool automatica, CancellationToken ct)
        {
            if (!await _paso.WaitAsync(0, ct).ConfigureAwait(false))
                throw new ErrorDeComando(CopiaEnCurso, "ya hay una copia en marcha");
            // Hallazgo de la prueba real en E: (2026-11-14): el servidor del pipe corta cada petición a los 30 s CANCELANDO su token, y una copia
            // manual de unos GB no cabe en 30 s: se cancelaba a medias y no dejaba ninguna versión. Ahora la copia manual vive con el token del
            // MÓDULO (se cancela al parar el servicio, no al vencer la petición) y la petición solo la espera: si vence, la copia sigue y
            // «copia.estado» dice en_curso. El semáforo lo suelta el propio trabajo al terminar, no la petición.
            Task<object> trabajo = Task.Run(() => HacerConPasoAsync(automatica, automatica ? ct : _cts.Token), CancellationToken.None);
            _trabajoManual = automatica ? _trabajoManual : trabajo;
            _ = trabajo.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
            return await trabajo.WaitAsync(ct).ConfigureAwait(false);
        }

        /// <summary>Hace la copia teniendo ya el semáforo <c>_paso</c>; lo suelta al terminar.</summary>
        private async Task<object> HacerConPasoAsync(bool automatica, CancellationToken ct)
        {
            try
            {
                DateTimeOffset ahora = _reloj();
                // Primero el destino: un intento sin disco no cuenta para el tope de frecuencia (si no, conectar el disco y pedir
                // la copia al instante daría «demasiado pronto»).
                if (!_destinoDisponible(_destino))
                {
                    lock (_candado) { _motivoDeEspera = "el destino no está disponible (¿el disco externo está conectado?)"; }
                    return new { exito = false, error = "El destino no está disponible. ¿Está conectado el disco externo?" };
                }
                lock (_candado)
                {
                    if (!automatica && _ultimoInicio is { } u && ahora - u < EntreCopiasMinimo)
                        throw new ErrorDeComando(DemasiadoPronto, "hubo una copia hace menos de un minuto: espera un poco");
                    _ultimoInicio = ahora;
                    _ultimoIntento = ahora;
                }

                string llamador = ClaveDelLlamador();
                (IReadOnlyList<string> carpetas, _) = _carpetas();
                // Un grupo por dueño, cada uno a su almacén. Sin carpetas, un solo intento al almacén del llamador (dice «no hay nada que copiar»).
                var grupos = carpetas.Where(Directory.Exists)
                    .GroupBy(c => _duenoDe(c) is { } sid && AlmacenDe(sid) is not null ? sid : CopiaVersionada.ClaveDeAdministradores, StringComparer.OrdinalIgnoreCase)
                    .Select(g => (Clave: g.Key, Carpetas: (IReadOnlyList<string>)g.ToList())).ToList();
                if (grupos.Count == 0) grupos.Add((llamador, Array.Empty<string>()));

                var resultados = new Dictionary<string, ResultadoDeCopia>(StringComparer.OrdinalIgnoreCase);
                (bool seguir, string? avisoDeRaices) = PrepararRaices();
                if (!seguir)
                {
                    resultados[llamador] = new ResultadoDeCopia(false, avisoDeRaices, null, 0, 0, 0, false, null);
                }
                else
                {
                    foreach ((string clave, IReadOnlyList<string> deEseDueno) in grupos)
                    {
                        string almacen = AlmacenDe(clave) ?? AlmacenDe(CopiaVersionada.ClaveDeAdministradores)!;
                        string? lector = clave == CopiaVersionada.ClaveDeAdministradores ? null : clave;
                        var cfg = new ConfiguracionDeCopia(deEseDueno, almacen, _versiones,
                            ProtegerCarpeta: _proteger is null ? null : c => _proteger(c, lector));
                        // La copia lee y hashea todo: fuera del hilo del pipe.
                        ResultadoDeCopia r = await CopiarVigilandoElDestinoAsync(cfg, ahora, ct).ConfigureAwait(false);
                        if (r.AvisoDeProteccion is null && avisoDeRaices is not null) r = r with { AvisoDeProteccion = avisoDeRaices };
                        resultados[clave] = r;
                        if (r.Correcto) RecontarSospechosas(almacen);
                        await EscribirEventoAsync(r, ct).ConfigureAwait(false);
                    }
                }

                bool todoBien = resultados.Values.All(x => x.Correcto);
                lock (_candado)
                {
                    foreach ((string clave, ResultadoDeCopia r) in resultados) _ultimoPorAlmacen[clave] = r;
                    _avisoDeProteccion = resultados.Values.Select(x => x.AvisoDeProteccion).FirstOrDefault(x => x is not null);
                    _motivoDeEspera = null;
                    if (todoBien) _ultimaCorrecta = ahora;
                }
                // Quien pidió la copia recibe el detalle de SU almacén; de los demás, solo si fallaron (sin sus rutas ni sus archivos).
                resultados.TryGetValue(llamador, out ResultadoDeCopia? mio);
                string? error = todoBien ? null
                    : string.Join(" ", resultados.Where(x => !x.Value.Correcto)
                                                 .Select(x => (x.Key == llamador ? "" : "(copia de otro usuario) ") + x.Value.Error));
                return new
                {
                    exito = todoBien,
                    error,
                    id = mio?.Instantanea?.Id,
                    archivos = mio?.Instantanea?.Entradas.Count ?? 0,
                    nuevos = mio?.ArchivosNuevos ?? 0,
                    omitidos = mio?.Instantanea?.Omitidos.Count ?? 0,
                    sospechosa = mio?.Instantanea?.Sospechosa ?? false,
                    motivo_sospecha = mio?.Instantanea?.MotivoSospecha,
                    aviso_proteccion = mio?.AvisoDeProteccion ?? avisoDeRaices
                };
            }
            finally { _paso.Release(); }
        }

        /// <summary>
        /// Antes de copiar: crea <c>&lt;destino&gt;\NexoCopiasPorUsuario</c> y la deja solo para SYSTEM y Administradores (sin listar: nadie ve los
        /// SID de los demás; cada usuario llega a su almacén sin poder listar lo de arriba). Si ya existe y es un enlace, NO se copia: podría
        /// llevar las copias a una carpeta que alguien sí puede leer. El almacén compartido de antes se vuelve solo de administradores.
        /// Devuelve si se puede seguir y, si algo quedó sin proteger, el motivo.
        /// </summary>
        private (bool Seguir, string? Aviso) PrepararRaices()
        {
            try
            {
                string destino = Path.GetFullPath(_destino);
                string porUsuario = Path.Combine(destino, CopiaVersionada.CarpetaPorUsuario);
                Directory.CreateDirectory(porUsuario);
                if ((File.GetAttributes(porUsuario) & FileAttributes.ReparsePoint) != 0)
                    return (false, "«" + porUsuario + "» es un enlace a otra carpeta: no se copia ahí. Bórralo (es solo el enlace) y vuelve a copiar.");
                if (_proteger is null) return (true, null);
                string? aviso = _proteger(porUsuario, null);
                string compartido = Path.Combine(destino, CopiaVersionada.CarpetaDeCopias);
                string? avisoCompartido = Directory.Exists(compartido) ? _proteger(compartido, null) : null;
                return (true, aviso ?? (avisoCompartido is null ? null : "Copias anteriores (" + compartido + "): " + avisoCompartido));
            }
            // Si ni siquiera se puede crear, la propia copia fallará al preparar su almacén y lo dirá con su motivo.
            catch (Exception e) { return (true, "No se pudo proteger la carpeta de copias por usuario: " + e.Message); }
        }

        /// <summary>Cada cuánto se comprueba que el destino sigue ahí mientras se copia. Interno: las pruebas lo acortan.</summary>
        internal TimeSpan IntervaloDeVigilancia { get; set; } = TimeSpan.FromSeconds(3);
        private const int FallosSeguidosParaAbortar = 2;

        /// <summary>
        /// Hallazgo de la prueba real en E: (2026-11-14): el USB se desconectó a mitad de una copia y el servicio se quedó «en curso» para siempre
        /// (la escritura a un dispositivo que ya no existe no vuelve). Ahora un vigilante compite con la copia: si el destino falla
        /// <see cref="FallosSeguidosParaAbortar"/> comprobaciones seguidas (una sola podría ser un tropiezo del USB), se da la copia por fallida,
        /// se suelta el semáforo y el estado deja de decir «en curso». Se pide parar a la copia, pero un hilo atascado en el disco no se puede
        /// forzar: queda huérfano y su resultado se descarta (nunca pisa el estado).
        /// </summary>
        private async Task<ResultadoDeCopia> CopiarVigilandoElDestinoAsync(ConfiguracionDeCopia cfg, DateTimeOffset ahora, CancellationToken ct)
        {
            using var vigia = CancellationTokenSource.CreateLinkedTokenSource(ct);
            Task<ResultadoDeCopia> copia = Task.Run(() => _copiar(cfg, ahora, vigia.Token), CancellationToken.None);
            Task desaparecio = Task.Run(() => DestinoDesaparecioAsync(vigia.Token), CancellationToken.None);
            Task primero = await Task.WhenAny(copia, desaparecio).ConfigureAwait(false);
            if (primero != desaparecio || !desaparecio.IsCompletedSuccessfully)
            {
                // Terminó la copia (bien, mal o cancelada); el vigilante ya no hace falta.
                vigia.Cancel();
                return await copia.ConfigureAwait(false);
            }
            vigia.Cancel();
            _ = copia.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
            return new ResultadoDeCopia(false,
                "El destino dejó de estar disponible a mitad de la copia (¿se desconectó el disco externo?). No quedó ninguna versión nueva: " +
                "vuelve a copiar cuando el disco esté conectado y sano.", null, 0, 0, 0, false, null);
        }

        /// <summary>Termina (con éxito) cuando el destino falla varias comprobaciones seguidas; si se cancela, lanza OperationCanceledException.</summary>
        private async Task DestinoDesaparecioAsync(CancellationToken ct)
        {
            int fallos = 0;
            while (true)
            {
                await Task.Delay(IntervaloDeVigilancia, ct).ConfigureAwait(false);
                bool disponible;
                try { disponible = await Task.Run(() => _destinoDisponible(_destino), CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); }
                catch (TimeoutException) { disponible = false; }                                  // la propia comprobación se atascó: tampoco hay disco
                catch (Exception e) when (e is not OperationCanceledException) { disponible = false; }
                fallos = disponible ? 0 : fallos + 1;
                if (fallos >= FallosSeguidosParaAbortar) return;
            }
        }

        private async Task EscribirEventoAsync(ResultadoDeCopia r, CancellationToken ct)
        {
            NexoEvent e;
            if (!r.Correcto)
            {
                e = new NexoEvent(ModuloOrigen.Amenazas, TipoEvento.CopiaFallida, "La copia de seguridad falló")
                { Severidad = Severidad.Media, Accion = Accion.Registrada, Cuerpo = r.Error ?? "sin detalle" };
            }
            else if (r.Instantanea!.Sospechosa)
            {
                e = new NexoEvent(ModuloOrigen.Amenazas, TipoEvento.CopiaSospechosa, "Copia de seguridad: muchos archivos cambiaron de golpe")
                {
                    Severidad = Severidad.Alta,
                    Accion = Accion.Registrada,
                    Cuerpo = r.Instantanea.MotivoSospecha + "\n\nNexo conservó todas las versiones anteriores. No restaures ni borres nada hasta revisar."
                };
            }
            else
            {
                e = new NexoEvent(ModuloOrigen.Amenazas, TipoEvento.CopiaHecha, "Copia de seguridad hecha")
                {
                    Severidad = Severidad.Info,
                    Accion = Accion.Registrada,
                    Cuerpo = r.Instantanea!.Entradas.Count + " archivos (" + r.ArchivosNuevos + " nuevos, " + r.ArchivosReutilizados + " sin cambios); "
                             + r.Instantanea.Omitidos.Count + " omitidos."
                };
            }
            if (r.Instantanea is not null)
            {
                e.Campos["archivos"] = r.Instantanea.Entradas.Count;
                e.Campos["omitidos"] = r.Instantanea.Omitidos.Count;
            }
            try { await _reportes.EscribirAsync(e, ct).ConfigureAwait(false); }
            catch (Exception) when (!ct.IsCancellationRequested) { /* el vault puede no estar: la copia ya se hizo */ }
        }

        private static int? ContarSospechosas(string almacen)
        {
            try { return CopiaVersionada.Listar(almacen, out _).Count(i => i.Sospechosa); }
            catch { return null; }
        }

        /// <summary>Vuelve a contar las sospechosas de un almacén y recuerda con qué estado de sus listas se contó.</summary>
        private void RecontarSospechosas(string almacen)
        {
            string firma = CopiaVersionada.FirmaDeLasListas(almacen);
            int? n = ContarSospechosas(almacen);
            lock (_candado)
            {
                _sospechosasPorAlmacen.TryGetValue(almacen, out var antes);
                _sospechosasPorAlmacen[almacen] = (firma, n ?? antes.Sospechosas);
            }
        }

        private string? AvisoDeProteccion() { lock (_candado) return _avisoDeProteccion; }

        /// <summary>Si la carpeta va al almacén de esa clave (su dueño es ese usuario, o no es de nadie y la clave es la de administradores).</summary>
        private bool EsDe(string carpeta, string clave)
            => string.Equals(_duenoDe(carpeta) is { } sid && AlmacenDe(sid) is not null ? sid : CopiaVersionada.ClaveDeAdministradores, clave, StringComparison.OrdinalIgnoreCase);

        private object Estado()
        {
            // Todo lo que habla de copias concretas (versiones, sospechosas, la última copia, las carpetas) es del almacén DEL LLAMADOR.
            string llamador = ClaveDelLlamador();
            string? almacen = AlmacenDe(llamador);
            ResultadoDeCopia? u; DateTimeOffset? ok; string? espera; DateTimeOffset? intento;
            lock (_candado) { _ultimoPorAlmacen.TryGetValue(llamador, out u); ok = _ultimaCorrecta; espera = _motivoDeEspera; intento = _ultimoIntento; }
            bool disponible = _destinoDisponible(_destino);
            int? sospechosas = null;
            int versiones = 0, ilegibles = 0;
            if (disponible && almacen is not null)
            {
                string firma = CopiaVersionada.FirmaDeLasListas(almacen);
                bool falta; lock (_candado) falta = !_sospechosasPorAlmacen.TryGetValue(almacen, out var c) || c.Sospechosas is null || c.Firma != firma;
                if (falta) RecontarSospechosas(almacen);
                lock (_candado) sospechosas = _sospechosasPorAlmacen.TryGetValue(almacen, out var c2) ? c2.Sospechosas : null;
                try { versiones = CopiaVersionada.Listar(almacen, out ilegibles).Count; } catch { ilegibles = 1; }
            }
            (IReadOnlyList<string> todas, IReadOnlyList<CarpetaSinSenuelo> todasDescartadas) = _carpetas();
            List<string> carpetas = todas.Where(c => EsDe(c, llamador)).ToList();
            List<CarpetaSinSenuelo> descartadas = todasDescartadas.Where(x => EsDe(x.Carpeta, llamador)).ToList();
            return new
            {
                activo = true,
                destino = _destino,
                // Donde están las copias de quien pregunta: la ventana lista, verifica y restaura desde aquí, con sus permisos.
                destino_propio = almacen,
                destino_disponible = disponible,
                versiones_a_conservar = _versiones,
                versiones_en_destino = versiones,
                listas_ilegibles = ilegibles,
                // null = no se sabe (el disco no ha estado conectado desde que arrancó el servicio).
                sospechosas_guardadas = sospechosas,
                automatica_cada_horas = _cada is null ? (double?)null : _cada.Value.TotalHours,
                en_curso = _paso.CurrentCount == 0,
                ultimo_intento = intento,
                ultima_correcta = ok,
                ultimo = u is null ? null : new
                {
                    correcto = u.Correcto,
                    error = u.Error,
                    archivos = u.Instantanea?.Entradas.Count ?? 0,
                    nuevos = u.ArchivosNuevos,
                    reutilizados = u.ArchivosReutilizados,
                    omitidos = u.Instantanea?.Omitidos.Count ?? 0,
                    primeros_omitidos = (u.Instantanea?.Omitidos ?? Array.Empty<OmitidoEnCopia>()).Take(20).Select(o => new { ruta = o.Ruta, motivo = o.Motivo }).ToList(),
                    sospechosa = u.Instantanea?.Sospechosa ?? false,
                    motivo_sospecha = u.Instantanea?.MotivoSospecha,
                    podadas = u.Podadas,
                    poda_suspendida = u.PodaSuspendida,
                    motivo_poda = u.MotivoDePoda
                },
                carpetas,
                sin_copia = descartadas.Select(x => new { carpeta = x.Carpeta, motivo = x.Motivo }).ToList(),
                aviso = espera,
                // null = protegida por la última copia, o todavía no se ha hecho ninguna en esta sesión del servicio.
                aviso_proteccion = AvisoDeProteccion(),
                nota = "La copia no está cifrada. Tus copias solo las puedes leer tú (y los administradores), y solo las pueden cambiar SYSTEM y los administradores, pero un programa con permisos de administrador sí podría borrarlas: lo ideal es un disco externo que solo se conecta para copiar."
            };
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            if (_bucle is not null)
            {
                try { await _bucle.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); }
                catch (TimeoutException) { }
            }
            if (_trabajoManual is { IsCompleted: false } manual)
            {
                try { await manual.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false); }
                catch (Exception) { /* cancelada o ya fallida: no importa al apagar */ }
            }
            _cts.Dispose();
        }
    }

    public sealed class ModuloCopiaApagado : IModuloDelServicio
    {
        public IReadOnlyList<string> Metodos { get; } = new[] { "copia.estado", "copia.hacer", "copia.descartar" };

        public Task<object?> ManejarAsync(string metodo, JsonElement? parametros, CancellationToken ct)
            => metodo switch
            {
                "copia.estado" => Task.FromResult<object?>(new
                {
                    activo = false,
                    nota = "La copia versionada está apagada. Se activa en appsettings.json (Nexo:Copia:Activo y Nexo:Copia:Destino)."
                }),
                "copia.hacer" or "copia.descartar" => throw new ErrorDeComando(CodigoDeError.ParametrosInvalidos, "la copia versionada está apagada"),
                _ => throw new ErrorDeComando(CodigoDeError.MetodoDesconocido, "metodo desconocido")
            };
    }
}
