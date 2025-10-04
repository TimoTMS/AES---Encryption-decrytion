from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Hash import HMAC, SHA256
from tkinter import Tk
from tkinter.filedialog import askopenfilename, asksaveasfilename

SALT_SIZE = 16                                              # A random value added to the password to ensure unique key derivation
IV_SIZE = 16                                                # AES block size
HMAC_SIZE = 32                                              # SHA-256 output size
PBKDF2_ITER = 200_000                                       # Number of iterations for PBKDF2

def derive_key(password, salt):
    """Derive a 16-byte AES key from a password using PBKDF2-SHA256"""
    return PBKDF2(password.encode(), salt, dkLen=16, count=PBKDF2_ITER, hmac_hash_module=SHA256)

def encrypt_file(file_path, password):
    salt = get_random_bytes(SALT_SIZE)                      # Unique salt for this file
    key = derive_key(password, salt)                        # Derive key from password and salt
    iv = get_random_bytes(IV_SIZE)                          # Unique IV for this encryption

    with open(file_path, 'rb') as f:
        plaintext = f.read()

    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))

    # HMAC for authentication
    h = HMAC.new(key, digestmod=SHA256)
    h.update(salt + iv + ciphertext)
    tag = h.digest()

    out_path = asksaveasfilename(title="Save encrypted file", defaultextension=".enc")
    if not out_path:
        raise ValueError("No save path provided")

    with open(out_path, 'wb') as f:
        f.write(salt + iv + ciphertext + tag)

    print(f"File encrypted and saved as: {out_path}")
    return out_path

def decrypt_file(file_path, password):
    with open(file_path, 'rb') as f:
        data = f.read()                                     # Read entire file
        salt = data[:SALT_SIZE]                             # Extract salt, iv, ciphertext, and HMAC tag
        iv = data[SALT_SIZE:SALT_SIZE+IV_SIZE]
        tag = data[-HMAC_SIZE:]
        ciphertext = data[SALT_SIZE+IV_SIZE:-HMAC_SIZE]

    key = derive_key(password, salt)

    # verify HMAC for authentication
    h = HMAC.new(key, digestmod=SHA256)
    h.update(salt + iv + ciphertext)
    h.verify(tag)

    cipher = AES.new(key, AES.MODE_CBC, iv)                 # Decrypt
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)

    out_path = asksaveasfilename(title="Save decrypted file", defaultextension=".dec")
    if not out_path:
        raise ValueError("No save path provided")

    with open(out_path, 'wb') as f:
        f.write(plaintext)

    print(f"File decrypted and saved as: {out_path}")
    return out_path

def main():
    Tk().withdraw()                                         # Hide root window
    # Schleife, bis eine gültige Operation gewählt wird
    while True:
        operation = input("Choose operation (encrypt/decrypt): ").strip().lower()
        if operation in ('e', 'encrypt'):
            operation = 'encrypt'
            break
        elif operation in ('d', 'decrypt'):
            operation = 'decrypt'
            break
        else:
            print("Invalid input. Please enter 'encrypt' or 'decrypt'.")


    # File selection via GUI
    # Schleife, bis eine Datei ausgewählt wurde
    while True:
        if operation == 'encrypt':
            file_path = askopenfilename(title="Select file to encrypt")
        else:
            file_path = askopenfilename(title="Select file to decrypt")

        if file_path:
            break
        print("No file selected.")

    # Schleife, bis ein Passwort eingegeben wurde
    while True:
        password = input("Enter password: ")
        if  password:
            break
        else:
            print("Password cannot be empty.")


    if operation == 'encrypt':
        print("Where to save the encrypted file?")
        encrypt_file(file_path, password)
    else:
        print("Where to save the decrypted file?")
        decrypt_file(file_path, password)

if __name__ == "__main__":
    main()
