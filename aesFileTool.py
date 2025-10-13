from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Hash import HMAC, SHA256
from tkinter import Tk
from tkinter.filedialog import askopenfilename, asksaveasfilename

SALT_SIZE = 16                                              # A random value added to the password to ensure unique key derivation
IV_SIZE = 16                                                # AES block size
HMAC_SIZE = 32                                              # SHA-256 output size, HMAC for authentication only, if data is manipulated, decryption will fail
PBKDF2_ITER = 200_000                                       # Number of iterations for hashing in PBKDF2

# wandelt Passwort in einen AES-Schlüssel um.  PBKDF2 wird mit SHA-256 verwendet, damit der Schlüssel stark ist.
def derive_key(password, salt):
    return PBKDF2(password.encode(), salt, dkLen=16, count=PBKDF2_ITER, hmac_hash_module=SHA256)

# Wählt den AES-Modus welche der Benutzer ausgewählt hat
def getAESMode(aesMode):
    if aesMode == 'ecb':
        return AES.MODE_ECB
    elif aesMode == 'cbc':
        return AES.MODE_CBC
    elif aesMode == 'ctr':
        return AES.MODE_CTR
    elif aesMode == 'ccm':
        return AES.MODE_CCM
    elif aesMode == 'gcm':
        return AES.MODE_GCM
    else:
        raise ValueError("Invalid AES mode. Choose from ECB, CBC, CTR, CCM, GCM.")

def encrypt_file(file_path, password, aesMode):
    salt = get_random_bytes(SALT_SIZE)                      # erstellen einer zufälligen Zahl
    key = derive_key(password, salt)
    iv = get_random_bytes(IV_SIZE)
    thisAESMode = getAESMode(aesMode)

    with open(file_path, 'rb') as f:                        # Daten aus der Datei lesen
        plaintext = f.read()

    cipher = AES.new(key, thisAESMode, iv)                  # Erstellen des cipher
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))

    # HMAC for authentication
    h = HMAC.new(key, digestmod=SHA256)
    h.update(salt + iv + ciphertext)
    tag = h.digest()

    # Store salt, iv, ciphertext, and HMAC tag in the output file
    out_path = asksaveasfilename(title="Save encrypted file", defaultextension=".enc")
    if not out_path:
        raise ValueError("No save path provided")

    with open(out_path, 'wb') as f:
        f.write(salt + iv + ciphertext + tag)

    print(f"File encrypted and saved as: {out_path}")
    return out_path

def decrypt_file(file_path, password, aesMode):
    thisAESMode = getAESMode(aesMode)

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
    h.verify(tag)                                           # Aufgabenbedingung: wenn Daten manipuliert wurden, schlägt die Entschlüsselung fehl

    cipher = AES.new(key, thisAESMode, iv)                 # Decrypt
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size) # Unpad plaintext: padding is removed

    # Save decrypted file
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

    while True:
        aesMode = input("Encrypt/Decrypt Mode (ECB,CBC,CTR,CCM,GCM: ").strip().lower()
        if aesMode in ('ecb','cbc','ctr','ccm','gcm'):
            break
        else:
            print("Invalid input. Please enter 'ECB', 'CBC', 'CTR', 'CCM' or 'GCM'.")
    # Schleife, bis ein Passwort eingegeben wurde
    while True:
        password = input("Enter password: ")
        if  password:
            break
        else:
            print("Password cannot be empty.")
    if operation == 'encrypt':
        print("Where to save the encrypted file?")
        encrypt_file(file_path, password, aesMode)
    else:
        print("Where to save the decrypted file?")
        decrypt_file(file_path, password, aesMode)

if __name__ == "__main__":
    main()
