# AES File Encryptor / Decryptor

Python tool to **encrypt/decrypt files** using AES with multiple modes and HMAC for authentication.

## Features

* AES modes: `ECB`, `CBC`, `CTR`, `CCM`, `GCM`
* Password-based encryption via **PBKDF2 + SHA-256**
* Random **salt** and **IV** per file
* **HMAC** to detect tampering
* GUI for file selection (Tkinter)

## Usage

```bash
python aes_file_tool.py
```

1. Choose `encrypt` or `decrypt`
2. Select file via GUI
3. Pick AES mode
4. Enter password
5. Choose save location via GUI

## Security

* PBKDF2 with 200,000 iterations
* Random salt & IV for each file
* HMAC ensures integrity

## Requirements

```bash
pip install pycryptodome
```

