from pathlib import Path
from urllib.request import urlretrieve

for name, url in [
    (
        "url.zip",
        "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
    ),
    (
        "email.jsonl",
        "https://huggingface.co/datasets/Teddyha/phishing_benign_email_dataset/resolve/ce65d43bf5866122c6e574dc9e10044cbbcb22d1/phishing%20and%20benign%20email%20dataset.jsonl",
    ),
]:
    urlretrieve(url, Path(__file__).with_name(name))
