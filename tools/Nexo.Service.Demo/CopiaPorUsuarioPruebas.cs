using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using Nexo.Modules.Threats.Ransomware;
using Nexo.Service;

namespace Nexo.Service.Demo
{
    internal static partial class Program
    {
        /// <summary>
        /// La clave del almacén de quien llama en estas pruebas: sin pipe, el servicio usa la identidad del propio proceso (su SID en Windows; en
        /// otro sistema, la de administradores). Las pruebas fijan el dueño de las carpetas a esta clave para no depender de quién es el dueño real
        /// de %TEMP% (un administrador elevado crea archivos cuyo dueño es el grupo Administradores).
        /// </summary>
        internal static string ClaveDePrueba { get; } = OperatingSystem.IsWindows()
            ? System.Security.Principal.WindowsIdentity.GetCurrent().User!.Value
            : CopiaVersionada.ClaveDeAdministradores;

        /// <summary>El lector con que se protege el almacén de la clave de prueba (null si es el de administradores).</summary>
        internal static string? LectorDePrueba => ClaveDePrueba == CopiaVersionada.ClaveDeAdministradores ? null : ClaveDePrueba;

        internal static string AlmacenDePrueba(string destino) => CopiaVersionada.DestinoDeUsuario(destino, ClaveDePrueba)!;

        /// <summary>
        /// Un almacén por usuario: con carpetas de dos dueños, cada una va a su almacén, cada almacén se protege para que solo lo lea su dueño, el
        /// almacén compartido de antes se deja solo para administradores, y el estado solo cuenta lo de quien pregunta. Antes todo iba a un único
        /// almacén con lectura para todos los Usuarios: en un equipo compartido, cualquiera leía las copias de los documentos de los demás.
        /// </summary>
        public static async Task ProbarCopiaPorUsuario()
        {
            Console.WriteLine("Copia versionada: un almacén por usuario, que solo lee su dueño");
            string raiz = Path.Combine(Path.GetTempPath(), "nexo-copia-usuarios-" + Guid.NewGuid().ToString("N"));
            string mios = Path.Combine(raiz, "mios"), deOtro = Path.Combine(raiz, "de-otro"), destino = Path.Combine(raiz, "copia");
            const string Otro = "S-1-5-21-1111111111-2222222222-3333333333-1001";
            Directory.CreateDirectory(mios);
            Directory.CreateDirectory(deOtro);
            File.WriteAllText(Path.Combine(mios, "mio.txt"), "mío");
            File.WriteAllText(Path.Combine(deOtro, "secreto-1.txt"), "del otro 1");
            File.WriteAllText(Path.Combine(deOtro, "secreto-2.txt"), "del otro 2");
            // Un almacén de antes (compartido, legible por todos): debe volver a protegerse sin lectores.
            string compartido = Path.Combine(destino, CopiaVersionada.CarpetaDeCopias);
            Directory.CreateDirectory(compartido);
            try
            {
                var ahora = new DateTimeOffset(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);
                var protegidas = new List<(string Ruta, string? Lector)>();
                string? duenoDe(string c) => c.StartsWith(deOtro, StringComparison.OrdinalIgnoreCase) ? Otro : ClaveDePrueba;
                var sinCopiaDelOtro = new CarpetaSinSenuelo(Path.Combine(deOtro, "OneDrive"), "carpeta de OneDrive");
                var m = new ModuloCopia(() => (new[] { mios, deOtro }, new[] { sinCopiaDelOtro }), destino, 3, null, new EscritorFalso(), reloj: () => ahora,
                                        proteger: (ruta, lector) => { protegidas.Add((ruta, lector)); return null; }, duenoDe: duenoDe);

                var h = await PedirSenuelos(m, "copia.hacer", null);
                Check(h.Ok && h.R!.Value.GetProperty("exito").GetBoolean(), "copia.hacer con carpetas de dos dueños: correcta", h.R?.ToString());
                Check(h.R!.Value.GetProperty("archivos").GetInt32() == 1, "la respuesta solo cuenta los archivos de quien la pidió (1, no 3)");

                string almacenMio = AlmacenDePrueba(destino), almacenDelOtro = CopiaVersionada.DestinoDeUsuario(destino, Otro)!;
                List<Instantanea> lasMias = CopiaVersionada.Listar(almacenMio, out _), lasDelOtro = CopiaVersionada.Listar(almacenDelOtro, out _);
                Check(lasMias.Count == 1 && lasMias[0].Entradas.All(e => e.Origen == mios) && lasMias[0].Entradas.Count == 1,
                      "mi almacén solo tiene mis archivos");
                Check(lasDelOtro.Count == 1 && lasDelOtro[0].Entradas.All(e => e.Origen == deOtro) && lasDelOtro[0].Entradas.Count == 2,
                      "el almacén del otro solo tiene los suyos");
                Check(!Directory.Exists(Path.Combine(compartido, "instantaneas")), "no se escribe nada nuevo en el almacén compartido de antes");

                Check(protegidas.Contains((Path.Combine(almacenDelOtro, CopiaVersionada.CarpetaDeCopias), Otro)),
                      "el almacén del otro se protege para que SOLO él lo lea", string.Join(" | ", protegidas));
                Check(protegidas.Contains((Path.Combine(almacenMio, CopiaVersionada.CarpetaDeCopias), LectorDePrueba)),
                      "el mío, para que solo lo lea yo");
                Check(protegidas.Contains((Path.Combine(destino, CopiaVersionada.CarpetaPorUsuario), null)),
                      "la carpeta que los agrupa, sin lectores (nadie lista los SID de los demás)");
                Check(protegidas.Contains((compartido, null)), "el almacén compartido de antes queda solo para administradores");
                Check(!protegidas.Any(p => p.Lector is not null && p.Lector != Otro && p.Lector != LectorDePrueba), "nadie más recibe lectura");

                JsonElement e = (await PedirSenuelos(m, "copia.estado", null)).R!.Value;
                Check(e.GetProperty("destino_propio").GetString() == almacenMio, "el estado dice dónde están MIS copias (destino_propio)");
                Check(e.GetProperty("versiones_en_destino").GetInt32() == 1 && e.GetProperty("ultimo").GetProperty("archivos").GetInt32() == 1,
                      "versiones y última copia: las mías");
                var carpetas = e.GetProperty("carpetas").EnumerateArray().Select(x => x.GetString()).ToList();
                Check(carpetas.Count == 1 && carpetas[0] == mios, "el estado no enseña las carpetas del otro", string.Join(" | ", carpetas));
                Check(e.GetProperty("sin_copia").GetArrayLength() == 0, "ni las carpetas descartadas del otro");

                var vista = Nexo.Ui.Desktop.Nucleo.LectorDeCopia.Estado(new Nexo.Ui.Desktop.Nucleo.RespuestaCruda(true, null, e));
                Check(vista.Valor?.Almacen == almacenMio, "la ventana lista, verifica y restaura desde mi almacén", vista.Error);

                // Un enlace en lugar de la carpeta por usuario podría llevar las copias a un sitio que alguien sí lee: no se copia.
                string raiz2 = Path.Combine(raiz, "con-enlace"), lejos = Path.Combine(raiz, "lejos");
                Directory.CreateDirectory(raiz2);
                Directory.CreateDirectory(lejos);
                bool hayEnlace;
                try { Directory.CreateSymbolicLink(Path.Combine(raiz2, CopiaVersionada.CarpetaPorUsuario), lejos); hayEnlace = true; }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException) { hayEnlace = false; }
                if (hayEnlace)
                {
                    var m2 = new ModuloCopia(() => (new[] { mios }, Array.Empty<CarpetaSinSenuelo>()), raiz2, 3, null, new EscritorFalso(), reloj: () => ahora,
                                             proteger: (_, _) => null, duenoDe: _ => ClaveDePrueba);
                    var h2 = await PedirSenuelos(m2, "copia.hacer", null);
                    Check(h2.Ok && !h2.R!.Value.GetProperty("exito").GetBoolean() && (h2.R.Value.GetProperty("error").GetString() ?? "").Contains("enlace"),
                          "si la carpeta por usuario es un enlace, no se copia y se dice por qué", h2.R?.ToString());
                    Check(!Directory.EnumerateFileSystemEntries(lejos).Any(), "y no se escribe nada al otro lado del enlace");
                    Directory.Delete(Path.Combine(raiz2, CopiaVersionada.CarpetaPorUsuario));   // solo el enlace
                }
                else Console.WriteLine("  [AVISO] No se pudo crear el enlace de prueba; esa parte no se ejecutó.");

                Check(CopiaVersionada.DestinoDeUsuario(destino, @"..\..\Windows") is null && CopiaVersionada.DestinoDeUsuario(destino, "S-1-5/../x") is null
                      && CopiaVersionada.DestinoDeUsuario(destino, "cualquiera") is null,
                      "una clave que no es un SID ni la de administradores no forma ninguna ruta");
            }
            finally { try { Directory.Delete(raiz, true); } catch { } }
            Console.WriteLine();
        }
    }
}
