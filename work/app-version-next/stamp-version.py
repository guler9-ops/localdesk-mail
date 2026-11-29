"""Private offline candidate. Changes only two version fields in a copied plist."""
import argparse
import datetime
import json
import plistlib
import re
from pathlib import Path


def versions(release, ui):
    if not isinstance(release, str) or not re.fullmatch(r'[1-9][0-9]{0,3}', release):
        raise ValueError('release-number must be a canonical integer from 1 through 9999')
    if not isinstance(ui, str) or not re.fullmatch(r'[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[1-9][0-9]{0,3}', ui):
        raise ValueError('ui-version must be YYYY.MM.DD.revision, revision 1 through 9999')
    year, month, day, _ = map(int, ui.split('.'))
    datetime.date(year, month, day)
    return {'CFBundleShortVersionString': release + '.0.0', 'CFBundleVersion': release}


def transform(data, release, ui, html):
    fields = versions(release, ui)
    matches = re.findall(r"\bconst outlookUiVersion='([^']+)';", html)
    if matches != [ui]:
        raise ValueError('UI version must match exactly one actual HTML version declaration')
    value = plistlib.loads(data)
    if not isinstance(value, dict) or not isinstance(value.get('CFBundleIdentifier'), str) or not value['CFBundleIdentifier']:
        raise ValueError('source must be a bundle plist with an existing identifier')
    if any(not isinstance(value.get(k), str) for k in fields):
        raise ValueError('source must already contain both string version fields')
    result = {**value, **fields}
    assert {k: v for k, v in result.items() if k not in fields} == {k: v for k, v in value.items() if k not in fields}
    fmt = plistlib.FMT_BINARY if data.startswith(b'bplist00') else plistlib.FMT_XML
    return plistlib.dumps(result, fmt=fmt, sort_keys=False)


def guide(release, ui):
    versions(release, ui)
    return f'''# Outlook Lokal aktualisieren – Version {release}

1. In der bisher geöffneten **Outlook Lokal**-App **Beenden** wählen oder **⌘Q** drücken. Warten, bis das Appfenster geschlossen ist. Bei einer Meldung zur noch nicht bestätigten Beendigung diese zuerst abschließen.
2. Den alten Outlook-Lokal-Tab im Browser schließen.
3. Die neue ZIP-Datei vollständig in einen **neuen Ordner** entpacken. Alle enthaltenen Dateien zusammenlassen.
4. **Outlook Lokal.app aus diesem neuen Ordner** öffnen. Falls nötig im Appfenster **Outlook öffnen** wählen. Das Appfenster während der Nutzung geöffnet lassen.
5. Im geöffneten Outlook **Einstellungen → Über Outlook Lokal** aufrufen. Dort muss **Version der Oberfläche: {ui}** stehen. Bei einer anderen Nummer prüfen, ob die App aus dem gerade entpackten Ordner gestartet wurde.

Dieses Paket: **Version {release}**, App-Version **{release}.0.0**, Build **{release}**, Oberfläche **{ui}**. Die Versionsnummern kennzeichnen unterschiedliche Teile desselben Pakets.
'''


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['source', 'output', 'release-number', 'ui-version', 'html', 'guide-output']:
        p.add_argument('--' + name, required=True)
    a = p.parse_args()
    source, output, html, doc = map(Path, [a.source, a.output, a.html, a.guide_output])
    paths = [source.resolve(), html.resolve(), output.resolve(), doc.resolve()]
    if len(set(paths)) != 4:
        p.error('source, HTML and both outputs must be distinct paths')
    try:
        result = transform(source.read_bytes(), a.release_number, a.ui_version, html.read_text())
        text = guide(a.release_number, a.ui_version)
        for target, content in [(output, result), (doc, text.encode())]:
            if not target.parent.is_dir():
                raise ValueError('output parent must exist')
            if target.exists() and target.read_bytes() != content:
                raise ValueError('refusing to overwrite a different existing output')
    except (ValueError, TypeError, OverflowError, OSError, plistlib.InvalidFileException) as exc:
        p.error(str(exc))
    output.write_bytes(result)
    doc.write_text(text)
    print(json.dumps({'releaseNumber': a.release_number, 'uiVersion': a.ui_version, **versions(a.release_number, a.ui_version)}, sort_keys=True))


if __name__ == '__main__':
    main()
