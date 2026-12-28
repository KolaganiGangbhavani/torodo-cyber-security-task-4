import sys
sys.path.insert(0, "starter")
from vulntriage.versions import compare

tests = [
    ("jsreg", "1.9.3", "1.10.0", -1),
    ("pyreg", "1.0rc1", "1.0", -1),
    ("pyreg", "1.0", "1.0.post1", -1),
    ("pyreg", "2!1.0", "1!9.9", 1),
    ("osdeb", "1.0~rc1", "1.0", -1),
    ("osdeb", "1:0.5", "9.9", 1),
]

for eco, a, b, expected in tests:
    result = compare(eco, a, b)
    print(eco, a, b, result, "OK" if result == expected else "WRONG")