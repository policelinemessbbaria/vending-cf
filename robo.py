import time,random
from machine import Pin,I2C
import ssd1306
o=ssd1306.SSD1306_I2C(128,64,I2C(0,scl=Pin(9),sda=Pin(8)))
S=[0,0,0]
ZZ=[0]
def rr(x,y,w,h,r):
    o.fill_rect(x+r,y,w-2*r,h,1)
    o.fill_rect(x,y+r,w,h-2*r,1)
    for a in (x+r,x+w-r-1):
        for b in (y+r,y+h-r-1):
            o.ellipse(a,b,r,r,1,True)
def heart(cx,cy):
    o.ellipse(cx-9,cy-7,10,10,1,True)
    o.ellipse(cx+9,cy-7,10,10,1,True)
    for i in range(20):
        o.fill_rect(cx-19+i,cy-2+i,39-2*i,1,1)
def draw(px=0,py=0,lid=0,m=0,bl=0,g=0):
    o.fill(0)
    hw=22+g
    hh=23+g
    for k in (0,1):
        cx=34+60*k
        if bl:
            o.fill_rect(cx-hw,31,2*hw,4,1)
            continue
        if m==4:
            heart(cx,32+py)
            continue
        if m==3:
            o.ellipse(cx,32,hw,hh,1,True)
            o.ellipse(cx,44,hw+1,hh,0,True)
            continue
        rr(cx-hw,32-hh,2*hw,2*hh,12)
        p=10
        if g>4:
            p=5
        o.ellipse(cx+px,32+py,p,p,0,True)
        o.ellipse(cx+px-3,32+py-3,2,2,1,True)
        if lid:
            o.fill_rect(cx-hw,32-hh,2*hw,lid*2*hh//100,0)
        if m==1 or m==2:
            for i in range(2*hw):
                j=i
                if k==1:
                    j=2*hw-1-i
                if m==2:
                    j=2*hw-1-j
                o.fill_rect(cx-hw+i,32-hh,1,j*16//(2*hw)+2,0)
    if ZZ[0]>0:
        o.text('z',108,8)
    if ZZ[0]>1:
        o.text('Z',116,0)
    o.show()
def go(x,y,l=0,m=0,n=6,g=0,t=0):
    a,b,c=S
    for i in range(1,n+1):
        draw(a+(x-a)*i//n,b+(y-b)*i//n,c+(l-c)*i//n,m,0,g)
    S[0]=x
    S[1]=y
    S[2]=l
    if t:
        time.sleep_ms(t)
def blink():
    draw(S[0],S[1],S[2],0,1)
    time.sleep_ms(90)
    draw(S[0],S[1],S[2],0,0)
def look():
    go(-9,0,0,0,5,0,350)
    go(9,0,0,0,5,0,350)
    go(0,-8,0,0,5,0,250)
    go(-9,2,0,0,4,0,200)
    go(0,0,0,0,5,0,300)
    blink()
def sleepy():
    go(0,5,35,0,8,0,400)
    ZZ[0]=1
    go(0,7,60,0,8,0,500)
    ZZ[0]=2
    go(0,9,80,0,10,0,700)
    go(0,9,95,0,8,0,600)
    go(0,7,50,0,6,0,300)
    go(0,9,90,0,8,0,600)
    ZZ[0]=0
    go(0,0,0,0,3,4,500)
def happy():
    go(0,0,0,3,4,0,700)
    go(0,0,0,3,3,2,300)
    go(0,0,0,3,3,0,700)
def angry():
    go(0,2,0,1,5,0,1300)
def sad():
    go(0,6,0,2,6,0,1500)
def love():
    for i in range(4):
        go(0,-2,0,4,2,0,150)
        go(0,2,0,4,2,0,150)
def wow():
    go(0,0,0,0,3,5,1000)
SC=(look,sleepy,happy,angry,sad,love,wow,look)
def run(n=8):
    for i in range(n):
        random.choice(SC)()
        go(0,0,0,0,4,0,random.randint(300,900))
        blink()
