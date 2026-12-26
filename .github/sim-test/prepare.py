# Turns the copied web files inside the iPhone project into the self-driving test copy (build machine only).
import sys
p, tour = sys.argv[1] + '/index.html', open('.github/sim-test/tour.js').read()
s = open(p).read()
live = "var PUSH_URL = 'https://sow-tracker.carsonowens24.workers.dev';"
assert s.count(live) == 1
s = s.replace(live, "var PUSH_URL = 'http://localhost:9';")      # never talks to the real service
a = "  showShareState();\n  showLogo();\n"
assert s.count(a) == 1
s = s.replace(a, "  window.__dbg = { get data() { return data; }, save: save, render: render };\n" + a)
# The tour shows the app itself, so the first screen (farm account) is put off for the day
b = '<!--BODY-START-->'
assert s.count(b) == 1
s = s.replace(b, b + "<script>(function(){var d=new Date();localStorage.setItem('sowtracker.v1.later',new Date(d-d.getTimezoneOffset()*60000).toISOString().slice(0,10));})();</script>")
i = s.rindex('</body>')
s = s[:i] + '<script>\n' + tour + '</script>\n' + s[i:]
assert 'workers.dev' not in s
open(p, 'w').write(s)
print('Test copy ready')
