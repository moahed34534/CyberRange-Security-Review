import requests
from datetime import datetime

URL = "http://127.0.0.1:5000/login"
IDENTITY = "admin"
ATTEMPTS = 20
OUTPUT = "evidence/AUTH-04/after/evidence_AUTH-04_after.txt"

results = []
print(f"Testing {ATTEMPTS} failed login attempts against {URL}\n")

for i in range(1, ATTEMPTS + 1):
    r = requests.post(URL, data={"identity": IDENTITY, "password": f"wrong-guess-{i}"})
    has_invalid_msg = "Invalid credentials" in r.text
    has_lockout_msg = any(word in r.text.lower() for word in ["locked", "too many", "try again later"])
    line = (f"Attempt {i:2d}: status={r.status_code}, "
            f"response_time={r.elapsed.total_seconds():.3f}s, "
            f"shows_invalid_credentials={has_invalid_msg}, "
            f"shows_lockout_message={has_lockout_msg}")
    print(line)
    results.append(line)

# Save evidence to a file
with open(OUTPUT, "w", encoding="utf-8") as f:
    f.write("AUTH-04 - Rate limiting on /login (after fix)\n")
    f.write(f"Tested: {datetime.now().isoformat()}\n")
    f.write(f"Target: {URL}\n\n")
    f.write("\n".join(results))

print(f"\nSaved to {OUTPUT}")