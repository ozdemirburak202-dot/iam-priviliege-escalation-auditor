# iam-priviliege-escalation-auditor
CI
# iam-privilege-escalation-auditor

IAM ve kimlik olay loglarında tekrarlayan oturum hatalarını ve yüksek riskli yetki işlemlerini denetler. Odak: **Credential Access** ve yetki artışı riskleri.

## Kurulum ve Çalıştırma
```bash
pip install -r requirements.txt
python auditor.py --input samples/sample_data.json --config config/rules.json
pytest -v
