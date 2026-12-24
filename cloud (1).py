import network,time,_thread,gc,requests,machine,cfg
def G(p):
 h={'X-Key':cfg.DK}
 try:
  return requests.get(cfg.W+p,headers=h,timeout=10)
 except TypeError:
  return requests.get(cfg.W+p,headers=h)
def run(g):
 w=network.WLAN(network.STA_IF)
 w.active(True)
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
 bad=0
 def fl():
  c=g['last']
  if c!=st[0]:
   if st[1]>0:
    st[1]-=1
   else:
    G('/d/log').close()
    print('log')
   st[0]=c
  f=g.get('fails',0)
  if f!=st[2]:
   if st[1]>0:
    st[1]-=1
   st[2]=f
 while True:
  time.sleep_ms(1500)
  try:
   if not w.isconnected():
    bad+=1
    if bad%10==0:
     cn()
    print('no wifi')
    continue
   bad=0
   fl()
   r=G('/d/poll?s='+''.join(g['st']))
   t=r.text.strip()
   ok=r.status_code==200
   r.close()
   if not ok:
    print('srv',t[:20])
    continue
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
  except Exception as e:
   print('cloud',e)
  gc.collect()
def start(g):
 _thread.stack_size(16384)
 _thread.start_new_thread(run,(g,))
