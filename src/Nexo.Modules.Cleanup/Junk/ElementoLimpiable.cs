using System;

namespace Nexo.Modules.Cleanup.Junk
{
    /// <summary>Un archivo concreto candidato a borrarse, ya validado por el guardia.</summary>
    public sealed class ElementoLimpiable
    {
        public ElementoLimpiable(string ruta, long bytes, DateTimeOffset modificado, string reglaId, string categoria, string raiz)
        {
            Ruta = ruta;
            Bytes = bytes;
            Modificado = modificado;
            ReglaId = reglaId;
            Categoria = categoria;
            Raiz = raiz;
        }

        public string Ruta { get; }

        /// <summary>
        /// La carpeta de la regla que lo encontro (canonica). Al borrar se valida contra ELLA, no contra la carpeta del
        /// propio archivo: asi el guardia vuelve a revisar cada carpeta intermedia y nota si alguna paso a ser un enlace.
        /// </summary>
        public string Raiz { get; }
        public long Bytes { get; }
        public DateTimeOffset Modificado { get; }
        public string ReglaId { get; }
        public string Categoria { get; }

        public (string Ruta, long Bytes, DateTimeOffset Modificado) Huella => (Ruta, Bytes, Modificado);
    }
}
