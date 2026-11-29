#!/bin/zsh

resources="${0:A:h}/Outlook Lokal.app/Contents/Resources"
architecture="$(/usr/bin/uname -m)"
runtime="$resources/runtime/$architecture"
node="$runtime/node"
python="$runtime/python/bin/python3"

if [[ ! -x "$node" || ! -x "$python" || ! -r "$resources/Outlook-API.mjs" ]]; then
  print -u2 'Die mitgelieferten Programmdateien fehlen. Entpacken Sie das macOS-Paket vollständig und starten Sie die Datei aus dem entpackten Ordner.'
  exit 1
fi

cd -- "$resources" || exit 1
export PATH="$runtime:$runtime/python/bin:$PATH"
export OUTLOOK_PYTHON="$python"
unset OUTLOOK_NATIVE_REMINDERS
if (( $# == 0 )); then
  set -- --open
fi
exec "$node" Outlook-API.mjs "$@"
