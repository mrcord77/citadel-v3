from api import *
g=boot(D,'seed')
try:
 state=setup(g)
 state['record']=write(g,state['key'],0)
 (D/'fixture.json').write_text(json.dumps(state))
 g.halt()
finally:
 if g.p.poll() is None:g.cut()
print('seed guest cleanly shut down')
