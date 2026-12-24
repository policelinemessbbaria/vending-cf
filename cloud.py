import network,time,_thread,gc,requests,machine,cfg,socket,ssl,os,binascii
def G(p):
 h={'X-Key':cfg.DK}
 try:
  return requests.get(cfg.W+p,headers=h,timeout=10)
 except TypeError:
  return requests.get(cfg.W+p,headers=h)
def wo(h):
 s=socket.socket()
 s.settimeout(10)
 s.connect(socket.getaddrinfo(h,443)[0][-1])
 try:
  c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  c.verify_mode=ssl.CERT_NONE
  s=c.wrap_socket(s,server_hostname=h)
 except AttributeError:
  s=ssl.wrap_socket(s,server_hostname=h)
 k=binascii.b2a_base64(os.urandom(16)).strip().decode()
 q='GET /d/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nX-Key: %s\r\n\r\n'
 s.write((q%(h,k,cfg.DK)).encode())
 b=b''
 while b[-4:]!=b'\r\n\r\n':
  x=s.read(1)
  if not x:
   raise OSError('hs')
  b+=x
  if len(b)>1500:
   raise OSError('hs')
 if b' 101 ' not in b.split(b'\r\n')[0]+b' ':
  raise OSError('hs '+str(b[:24]))
 return s
def wf(s,op,d):
 n=len(d)
 m=os.urandom(4)
 s.write(bytes([0x80|op,0x80|n])+m+bytes([d[i]^m[i&3] for i in range(n)]))
def ws_send(s,t):
 wf(s,1,t.encode())
def rn(s,n):
 b=b''
 while len(b)<n:
  x=s.read(n-len(b))
  if not x:
   raise OSError('closed')
  b+=x
 return b
def ws_recv(s):
 s.settimeout(0.3)
 try:
  x=s.read(1)
 except OSError as e:
  if e.args and e.args[0] in (110,11,116):
   return None
  raise
 if x is None:
  return None
 if not x:
  raise OSError('closed')
 s.settimeout(5)
 op=x[0]&15
 n=rn(s,1)[0]&127
 if n==126:
  n=int.from_bytes(rn(s,2),'big')
 elif n==127:
  raise OSError('big')
 d=rn(s,n) if n else b''
 if op==8:
  raise OSError('close')
 if op==9:
  wf(s,10,d[:100])
  return None
 if op==1:
  return d.decode()
 return None
def run(g):
 w=network.WLAN(network.STA_IF)
 w.active(True)
 h=cfg.W.split('//')[1].split('/')[0]
 def cn():
  if w.isconnected():
   return
  try:
   getattr(cfg,'pick',lambda f:0)(1)
   w.connect(cfg.S,cfg.P)
  except OSError as e:
   print('cn',e)
 cn()
 st=[g['last'],0,g.get('fails',0)]
 def plog():
  G('/d/log').close()
 lg=[plog]
 def fl():
  c=g['last']
  if c!=st[0]:
   if st[1]>0:
    st[1]-=1
   else:
    lg[0]()
    print('log')
   st[0]=c
  f=g.get('fails',0)
  if f!=st[2]:
   if st[1]>0:
    st[1]-=1
   st[2]=f
 def cmd(t):
  if t=='GO':
   print('GO')
   while g['busy']:
    time.sleep_ms(200)
   fl()
   g['req']=1
   st[1]+=1
  elif t=='RF':
   print('RF')
   while g['busy']:
    time.sleep_ms(200)
   g['rf'](b'/ra')
  elif t=='RB':
   print('RB')
   while g['busy']:
    time.sleep_ms(200)
   machine.reset()
 def wsmode():
  s=None
  okc=0
  try:
   s=wo(h)
   okc=1
   print('ws up')
   lg[0]=lambda:ws_send(s,'l')
   sent=''
   hb=time.ticks_ms()
   while True:
    cur=''.join(g['st'])
    if cur!=sent:
     ws_send(s,'s:'+cur)
     sent=cur
    fl()
    if time.ticks_diff(time.ticks_ms(),hb)>15000:
     ws_send(s,'ping')
     hb=time.ticks_ms()
    t=ws_recv(s)
    if t:
     cmd(t)
    if not w.isconnected():
     raise OSError('wifi')
  except Exception as e:
   print('ws',e)
  lg[0]=plog
  try:
   s.close()
  except Exception:
   pass
  return okc
 def pollonce():
  fl()
  r=G('/d/poll?s='+''.join(g['st']))
  t=r.text.strip()
  ok=r.status_code==200
  r.close()
  if not ok:
   print('srv',t[:20])
  else:
   cmd(t)
 bad=0
 wsf=0
 pc=0
 while True:
  try:
   if not w.isconnected():
    bad+=1
    if bad%10==0:
     cn()
    print('no wifi')
    time.sleep_ms(1500)
    continue
   bad=0
   if wsf<3:
    if wsmode():
     wsf=0
    else:
     wsf+=1
    time.sleep_ms(2000)
   else:
    pollonce()
    pc+=1
    if pc>=40:
     pc=0
     wsf=0
    time.sleep_ms(1500)
  except Exception as e:
   print('cloud',e)
   time.sleep_ms(1500)
  gc.collect()
def start(g):
 _thread.stack_size(16384)
 _thread.start_new_thread(run,(g,))
