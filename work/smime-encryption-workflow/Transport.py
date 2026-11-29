"""Own offline fixture: actual candidate perform/build/SMTP DATA/APPEND, no socket."""
import importlib.util,json,sys,smtplib,socket,base64,hashlib
from pathlib import Path
source=Path(__file__).parent/'candidate/outputs/Outlook-Mail.py';sys.path.insert(0,str(source.parent))
spec=importlib.util.spec_from_file_location('actual_mail',source)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def forbidden(*args,**kwargs): raise AssertionError('Own test attempted a network socket')
socket.socket=forbidden
request=json.load(sys.stdin);action=request['action'];built=0;data_wire=None;appended=None
if action=='verify':
 print(json.dumps({'ok':True}));sys.exit(0)
partial=len(sys.argv)==2 and sys.argv[1]=='own-partial-recipient'
original=m.build_message
def once(*args,**kwargs):
 global built
 built+=1
 assert built==1 and action=='prepare-smime','Sealed transport rebuilt MIME'
 return original(*args,**kwargs)
m.build_message=once
class SMTP(smtplib.SMTP):
 def __init__(self):
  super().__init__();self.ehlo_resp=b'own';self.does_esmtp=True;self.esmtp_features={};self.sent=[]
  recipients=request['sealed']['recipients'];self.replies=iter([(250,b'mail')]+[(550,b'own refused') if partial and address=='hidden@example.invalid' else (250,b'recipient') for address in recipients]+[(354,b'data'),(250,b'accepted')])
 def send(self,value):self.sent.append(value.encode('ascii') if isinstance(value,str) else bytes(value))
 def getreply(self):return next(self.replies)
 def close(self):
  global data_wire
  if not self.sent:return
  data=self.sent[-1];assert data.endswith(b'\r\n.\r\n');wire=data[:-3];wire=wire.replace(b'\r\n..',b'\r\n.');wire=wire[1:] if wire.startswith(b'..') else wire
  expected=base64.b64decode(request['sealed']['wireBase64'],validate=True);assert wire==expected
  assert b'\r\nBcc:' not in wire and b'hidden@example.invalid' not in wire
  assert all(any(('rcpt to:<'+recipient+'>').encode().lower() in line.lower() for line in self.sent) for recipient in request['sealed']['recipients'])
  data_wire=hashlib.sha256(wire).hexdigest()
class IMAP:
 def __enter__(self):return self
 def __exit__(self,*args):return False
 def select(self,*args,**kwargs):return 'OK',[b'0']
 def uid(self,*args):assert args[0]=='SEARCH';return 'OK',[b'']
 def append(self,mailbox,flags,date,wire):
  global appended
  assert wire==base64.b64decode(request['sentWireBase64'],validate=True);appended=hashlib.sha256(wire).hexdigest();return 'OK',[b'append']
m.smtp_open=lambda *a:SMTP();m.smtp_login=lambda *a:None;m.imap_open=lambda *a:IMAP();m.imap_login=lambda *a:None
try:result=m.perform(request)
except Exception as error:
 # Deliberately avoid dumping request/MIME/password-bearing transport config.
 raise AssertionError('Own actual transport invocation failed: '+type(error).__name__) from None
assert built==(1 if action=='prepare-smime' else 0)
if action=='send-sealed':assert data_wire==request['sealed']['wireSha256']
if action=='archive-sent':assert appended==request['sentWireSha256']
print(json.dumps(result))
