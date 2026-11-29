#!/usr/bin/env python3
"""Reads source as text. Does not import/execute it or emit bytecode."""
import ast
from html.parser import HTMLParser
import json
from pathlib import Path
import sys
class Scripts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.scripts=[];self.current=None
    def handle_starttag(self, tag, attrs):
        if tag.lower()!='script': return
        attrs=dict(attrs);kind=attrs.get('type','').strip().lower()
        self.current=None
        if 'src' not in attrs and kind in ('','module','text/javascript','application/javascript'):
            self.current={'type':kind,'text':''}
    def handle_data(self,data):
        if self.current is not None:self.current['text']+=data
    def handle_endtag(self,tag):
        if tag.lower()=='script' and self.current is not None:
            self.scripts.append(self.current);self.current=None

def extract(text):
    parser=Scripts();parser.feed(text);parser.close()
    if parser.current is not None:raise ValueError('Unclosed inline script')
    return parser.scripts
if __name__=='__main__':
    if sys.argv[1:] == ['--self-test']:
        assert extract('<script type="application/json">broken</script><script src="x.js"></script><script>let x=1;</script>')==[{'type':'','text':'let x=1;'}]
        assert extract('<script type="module">export const x=1;</script>')[0]['type']=='module'
        ast.parse('x=1')
        try:ast.parse('def broken(')
        except SyntaxError:pass
        else:raise AssertionError('Invalid Python accepted')
        print('PASS 4 parser-only cases')
    else:
        path,kind=sys.argv[1:];text=Path(path).read_text(encoding='utf-8')
        if kind=='python':ast.parse(text,filename=path)
        elif kind=='html':print(json.dumps(extract(text)))
        else:raise ValueError('Unknown parse mode')
