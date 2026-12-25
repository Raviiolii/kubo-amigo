#!/bin/bash
# Kubo updater — descarga la última versión publicada por Isaac y la aplica.
# Doble clic en el icono "Actualizar Kubo" y listo. No necesita contraseña.
set -u
REPO="Raviiolii/kubo-amigo"
BASE="$HOME/kubo-phone"
LOG="$BASE/update.log"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
log(){ echo "$(date '+%F %T') $*" >> "$LOG"; }
notify(){ (zenity --info --no-wrap --timeout=12 --title="Kubo" --text="$1" 2>/dev/null || yad --info --timeout=12 --text="$1" 2>/dev/null || true) & }

notify "Actualizando Kubo, espera unos segundos…"
code=$(curl -sL -m 90 -o "$TMP/src.tar.gz" -w "%{http_code}" "https://codeload.github.com/$REPO/tar.gz/refs/heads/main")
if [ "$code" != "200" ]; then log "descarga fallida HTTP $code"; notify "No se pudo descargar la actualización (HTTP $code). Inténtalo de nuevo más tarde."; exit 1; fi
tar xzf "$TMP/src.tar.gz" -C "$TMP" || { log "tar falló"; notify "El paquete llegó dañado. No se aplicó nada."; exit 1; }
SRC="$TMP/kubo-amigo-main"
[ -d "$SRC/kubo" ] || { log "repo sin carpeta kubo"; notify "Paquete inesperado. No se aplicó nada."; exit 1; }

# integridad: los SHA256 que Isaac publicó dentro del propio repo (canal HTTPS)
if ! (cd "$SRC" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
    log "checksum NO coincide"; notify "El paquete no pasó la verificación de integridad. No se aplicó nada."; exit 2
fi

NEW=$(cat "$SRC/VERSION" 2>/dev/null || echo "?")
OLD=$(cat "$BASE/VERSION" 2>/dev/null || echo "0")

mkdir -p "$BASE/app" "$BASE/bin" "$BASE/data" "$BASE/cache"
# reparar dependencias del venv si faltan (cryptography romió el proxy una vez)
if [ -x "$BASE/venv/bin/python3" ] && [ -f "$SRC/requirements.txt" ]; then
    if ! "$BASE/venv/bin/python3" -c "import cryptography, pychromecast" >/dev/null 2>&1; then
        log "instalando dependencias python"
        "$BASE/venv/bin/pip" install -q -r "$SRC/requirements.txt" >>"$LOG" 2>&1 || log "pip falló (ver log)"
    fi
fi
cp -f "$SRC"/kubo/* "$BASE/app/"
cp -f "$SRC"/bin/* "$BASE/bin/"
chmod +x "$BASE/bin/"* 2>/dev/null
# auto-actualizar este propio script (mv atómico, seguro durante ejecución)
[ -f "$SRC/update.sh" ] && { cp -f "$SRC/update.sh" "$BASE/update.sh.tmp" && mv "$BASE/update.sh.tmp" "$BASE/update.sh" && chmod +x "$BASE/update.sh"; }
# respetar la IP del TV propio: el servidor de Isaac trae la suya
echo "$NEW" > "$BASE/VERSION"

export XDG_RUNTIME_DIR="/run/user/$(id -u)"
systemctl --user restart kubo 2>>"$LOG"
sleep 3
if systemctl --user is-active --quiet kubo; then
    log "update OK: v$OLD -> v$NEW"
    # ¿mantenimiento completo del sistema disponible? (instalado por Isaac una vez)
    if [ -x /usr/local/sbin/kubo-maint ] && ! ps -eo args | grep -q "[k]ubo-maint"; then
        notify "Kubo v$NEW — actualizando también el resto del equipo (tarda unos minutos)…"
        sudo -n /usr/local/sbin/kubo-maint >> "$LOG" 2>&1             && { log "mantenimiento completo OK"; notify "Todo actualizado: Kubo v$NEW + sistema. ¡Listo!"; }             || { log "kubo-maint falló"; notify "Kubo v$NEW aplicado, pero el mantenimiento del sistema falló (mirá maint.log)."; }
    else
        notify "Kubo actualizado a la versión $NEW. ¡Ya puedes abrirlo!"
    fi
else
    log "el servicio NO arrancó tras actualizar"
    notify "La actualización dejó a Kubo caído. Aviso enviado a Isaac (log: $LOG)."
fi
