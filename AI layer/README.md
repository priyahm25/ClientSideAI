# SecureSphere AI

## Install

```bash
pip install -r requirements.txt
```

## Usage

```python
from securesphere_ai import scan_file

result = scan_file("resume.docx")

print(result)
```

Example Output

```python
{
    "filename":"resume.docx",
    "prediction":"Safe",
    "confidence":99.82,
    "risk_level":"Low"
}
```