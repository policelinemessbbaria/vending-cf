import network,time,_thread,gc,requests,machine,cfg,socket,ssl,os,binascii
def G(p):
 h={'X-Key':cfg.DK}
 try:
  return requests.get(cfg.W+p,headers=h,timeout=10)
 except TypeError:
  return requests.get(cfg.W+p,headers=h)
def wo(h):
 raw=socket.socket()
 raw.settimeout(10)
 raw.connect(socket.getaddrinfo(h,443)[0][-1])
 try:
  c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  c.verify_mode=ssl.CERT_NONE
  s=c.wrap_socket(raw,server_hostname=h)
 except AttributeError:
  s=ssl.wrap_socket(raw,server_hostname=h)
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
 raw.setblocking(False)
 return (s,raw)
def wf(c,op,d):
 n=len(d)
 m=os.urandom(4)
 c[1].settimeout(5)
 c[0].write(bytes([0x80|op,0x80|n])+m+bytes([d[i]^m[i&3] for i in range(n)]))
 c[1].setblocking(False)
def ws_send(c,t):
 wf(c,1,t.encode())
def rd(c,n):
 try:
  return c[0].read(n)
 except OSError as e:
  if e.args and e.args[0] in (110,11,116):
   return None
  raise
def rn(c,n):
 b=b''
 t=time.ticks_ms()
 while len(b)<n:
  x=rd(c,n-len(b))
  if x is None:
   if time.ticks_diff(time.ticks_ms(),t)>5000:
    raise OSError('rt')
   time.sleep_ms(5)
   continue
  if not x:
   raise OSError('closed')
  b+=x
 return b
def ws_recv(c):
 x=rd(c,1)
 if x is None:
  return None
 if not x:
  raise OSError('closed')
 op=x[0]&15
 n=rn(c,1)[0]&127
 if n==126:
  n=int.from_bytes(rn(c,2),'big')
 elif n==127:
  raise OSError('big')
 d=rn(c,n) if n else b''
 if op==8:
  raise OSError('close')
 if op==9:
  wf(c,10,d[:100])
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
 st=[g['last'],g.get('fails',0)]
 q=[]
 pend=['']
 lastid=['']
 snd=[None]
 def hp(m):
  p={'l':'/d/log'}.get(m)
  if p is None:
   p='/d/ack?id=%s&r=%d'%(m[2:],1 if m[0]=='a' else 0)
  G(p).close()
 snd[0]=hp
 def fl():
  c=g['last']
  if c!=st[0]:
   st[0]=c
   if pend[0]:
    q.append('a:'+pend[0])
    pend[0]=''
   else:
    q.append('l')
  f=g.get('fails',0)
  if f!=st[1]:
   st[1]=f
   if pend[0]:
    q.append('f:'+pend[0])
    pend[0]=''
  while q:
   snd[0](q[0])
   print('sent',q[0])
   q.pop(0)
 def cmd(t):
  if t[:2]=='GO':
   i=t[3:]
   if i and i==lastid[0]:
    print('dup GO')
    return
   print('GO',i)
   while g['busy']:
    time.sleep_ms(200)
   fl()
   if pend[0]:
    q.append('f:'+pend[0])
   lastid[0]=i
   pend[0]=i
   g['req']=1
  elif t[:2]=='RF':
   print('RF',t)
   while g['busy']:
    time.sleep_ms(200)
   g['rf'](b'/r'+(t[2:3].encode() if t[2:3] else b'a'))
  elif t=='RB':
   print('RB')
   while g['busy']:
    time.sleep_ms(200)
   machine.reset()
 def wsmode():
  s=None
  t0=time.ticks_ms()
  try:
   s=wo(h)
   print('ws up')
   snd[0]=lambda m:ws_send(s,m)
   sent=''
   hb=time.ticks_ms()
   rx=hb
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
     rx=time.ticks_ms()
     cmd(t)
    elif t is None:
     time.sleep_ms(30)
    if time.ticks_diff(time.ticks_ms(),rx)>40000:
     raise OSError('stale')
    if not w.isconnected():
     raise OSError('wifi')
  except Exception as e:
   print('ws',e)
  snd[0]=hp
  try:
   s[0].close()
  except Exception:
   pass
  return s is not None and time.ticks_diff(time.ticks_ms(),t0)>20000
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
