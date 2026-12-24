#v5.1
import time,random,network,socket,cfg
from machine import Pin,PWM
import robo
MT=((4,2500,4915,7400),)
b=Pin(0,Pin.IN,Pin.PULL_UP)
sl=time.sleep_ms
busy=0
req=0
last=0
fails=0
lt=0
class Stop(Exception):
 pass
H='HTTP/1.1 200 OK'+chr(13)+chr(10)+'Content-Type: text/html; charset=utf-8'+chr(13)+chr(10)+chr(13)+chr(10)
P='<html><head><meta charset=utf-8></head><body style=text-align:center;font-size:30px><h2>&#2477;&#2503;&#2472;&#2509;&#2465;&#2495;&#2434; &#2478;&#2503;&#2486;&#2495;&#2472;</h2><a href=/go><button style=font-size:34px;padding:24px>&#2474;&#2509;&#2479;&#2494;&#2453;&#2503;&#2463; &#2470;&#2494;&#2451;</button></a></body></html>'
def load():
 try:
  t=open('stock').read()
 except OSError:
  t=''
 l=['0' if c=='0' else '1' for c in t[:2*len(MT)]]
 while len(l)<2*len(MT):
  l.append('1')
 return l
st=load()
def save():
 f=open('stock','w')
 f.write(''.join(st))
 f.close()
def nxt():
 for i in range(len(st)):
  if st[i]=='1':
   return i
 return -1
def R():
 h=H+'<html><head><meta charset=utf-8></head><body style=text-align:center;font-size:26px><h3>Stock</h3>'
 for i in range(len(MT)):
  h+='<p>M%d F:%s B:%s <a href=/r%d?k=%s>refill</a></p>'%(i+1,'YES' if st[2*i]=='1' else 'NO','YES' if st[2*i+1]=='1' else 'NO',i+1,pw)
 return h+'<p><a href=/ra?k=%s>refill all</a></p></body></html>'%pw
def rf(p):
 c=p[2:3]
 if c==b'a':
  for i in range(len(st)):
   st[i]='1'
 elif c and c in b'123456789':
  m=int(c)-1
  if m<len(MT):
   st[2*m]='1'
   st[2*m+1]='1'
 save()
ap=network.WLAN(network.AP_IF)
pw=getattr(cfg,'A','')
if len(pw)>=8:
 ap.active(True)
 ap.config(essid='Vending',authmode=network.AUTH_WPA2_PSK,password=pw)
 kq=b'k='+pw.encode()
else:
 ap.active(False)
 kq=None
a=socket.socket()
a.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
a.bind(('0.0.0.0',80))
a.listen(2)
a.setblocking(False)
def rel(p,n):
 p.duty_u16(0)
 sl(100)
 p.deinit()
 Pin(n,Pin.OUT,value=0)
def home():
 for m in MT:
  p=PWM(Pin(m[0]),freq=50)
  p.duty_u16(m[2])
  sl(500)
  rel(p,m[0])
home()
def poll():
 global req,lt
 if lt and time.ticks_diff(time.ticks_ms(),lt)>3000:
  lt=0
 ok=not busy and not lt
 if b.value()==0 and ok:
  req=1
 try:
  c,_=a.accept()
 except OSError:
  c=None
 if c:
  try:
   c.settimeout(2)
   r=c.recv(2048)
   x=r.split(b' ')
   q=x[1] if len(x)>1 else b''
   if q.startswith(b'/go'):
    if ok:
     req=1
    c.sendall(H+P)
   elif q.startswith(b'/r') and kq and kq in q:
    rf(q)
    c.sendall(R())
   else:
    c.sendall(H+P)
  except Exception:
   pass
  try:
   c.close()
  except Exception:
   pass
 if req and not busy:
  raise Stop
def nap(ms):
 while ms>0:
  sl(min(ms,40))
  ms-=40
  poll()
class T:pass
t=T()
for n in ('sleep','sleep_us','ticks_ms','ticks_us','ticks_diff','ticks_add'):
 setattr(t,n,getattr(time,n))
t.sleep_ms=nap
robo.time=t
robo.sleep_ms=nap
def show(s='THANK YOU',x=28):
 robo.o.text(s,x,55)
 robo.o.show()
def dispense():
 global busy,req,last,lt,fails
 busy=1
 i=nxt()
 if i<0:
  fails+=1
  robo.sad()
  show('SOLD OUT',32)
  sl(1500)
  req=0
  lt=time.ticks_ms() or 1
  busy=0
  return
 st[i]='0'
 save()
 pn,fr,mid,bk=MT[i//2]
 pos=bk if i%2 else fr
 robo.ZZ[0]=0
 robo.draw(0,0,0,4)
 show()
 p=PWM(Pin(pn),freq=50)
 p.duty_u16(pos);sl(700)
 p.duty_u16(mid);sl(700)
 rel(p,pn)
 for y in (-2,2,-2,2,-2,2):
  robo.draw(0,y,0,4)
  show()
  sl(250)
 robo.happy()
 robo.go(0,0,0,0,4,0,200)
 req=0
 last+=1
 lt=time.ticks_ms() or 1
 busy=0
IDLE=(robo.look,robo.look,robo.happy,robo.sleepy,robo.wow)
import cloud
cloud.start(globals())
print('ready',ap.active(),st)
while True:
 try:
  random.choice(IDLE)()
  robo.go(0,0,0,0,4,0,300)
  robo.blink()
 except Stop:
  dispense()
