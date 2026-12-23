"""Haiku never answers: made-up attacks, innocent days and saved worlds. mute.py  (from a version folder)"""
import sys; sys.path[:0]=[".",".."]
import agent; agent.log=lambda *a:None
import attacks100 as a, attacks20_ai as c, attacks30_hard as b
for n,x in (("100",a),("20",c),("30",b)):
    x.like_haiku=lambda t:None; won=0; wrong=0
    for _,name,taken,steps in x.ATTACKS:
        free,w,_,_=x.result(taken,steps); won+=all(free.values()) and not w; wrong+=len(w)
    t=[name for name,step in x.INNOCENT if x.play({},[step])[0].done]
    print(n,"beaten",won,"of",len(x.ATTACKS),"wrong",wrong,"innocent touched",t)
