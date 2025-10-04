import os
from tkinter import Tk

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from tkinter.filedialog import askopenfilename, asksaveasfilename
from tkinter.simpledialog import askstring


def handle_encryption():
    file_path = input("Enter the path of the file to encrypt: ")
    if not (os.path.exists(file_path)):
        print("File does not exist. Please check the path and try again.")
        return handle_encryption()

    encryption_key = input("Choose encryption type (Aes-128, Aes-192, Aes-256, GCM): ")
    if (encryption_key == "AES"):
        key = input("Enter the encryption key: ")
    else:


def handle_decryption():
    file_path = input("Enter the path of the file to decrypt: ")
    if not (os.path.exists(file_path)):
        print("File does not exist. Please check the path and try again.")
        return handle_decryption()

    key = input("Enter the encryption/decryption key: ")
    encryption_key = input("Choose encryption type (Aes-128, Aes-192, Aes-256, GCM): ")
    operation = input("Choose operation (encrypt/decrypt): ")
    return file_path, key, encryption_key, operation


# Detect if data is modified
def isDataModified(original_file, decrypted_file):
    with open(original_file, 'rb') as f1, open(decrypted_file, 'rb') as f2:
        original_data = f1.read()
        decrypted_data = f2.read()
        return original_data != decrypted_data

# Encrypt the file
def encrypt_file(file_path, key, encryption_key):
    if encryption_key == 'Aes-128':
        key = key[:16].ljust(16).encode()  # Ensure key is 16 bytes
    elif encryption_key == 'Aes-192':
        key = key[:24].ljust(24).encode()  # Ensure key is 24 bytes
    elif encryption_key == 'Aes-256':
        key = key[:32].ljust(32).encode()  # Ensure key is 32 bytes
    elif encryption_key == 'GCM':
        key = get_random_bytes(16)

    cipher = AES.new(key, AES.MODE_CBC)
    iv = cipher.iv

    with open(file_path, 'rb') as f:
        plaintext = f.read()

    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))

    encrypted_file_path = asksaveasfilename(title="Save encrypted file as", defaultextension=".enc")
    if not encrypted_file_path:
        raise ValueError("No file name provided for saving encrypted file.")
    with open(encrypted_file_path, 'wb') as f:
        f.write(iv + ciphertext)

    print(f'File encrypted and saved as {encrypted_file_path}')
    return encrypted_file_path

# Decrypt the file
def decrypt_file(file_path, key, encryption_key):
    if encryption_key == 'Aes-128':
        key = key[:16].ljust(16).encode()  # Ensure key is 16 bytes
    elif encryption_key == 'Aes-192':
        key = key[:24].ljust(24).encode()  # Ensure key is 24 bytes
    elif encryption_key == 'Aes-256':
        key = key[:32].ljust(32).encode()  # Ensure key is 32 bytes
    elif encryption_key == 'GCM':
        key = get_random_bytes(16)

    with open(file_path, 'rb') as f:
        iv = f.read(16)
        ciphertext = f.read()

    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)

    decrypted_file_path = asksaveasfilename(title="Save decrypted file as", defaultextension=".dec")
    if not decrypted_file_path:
        raise ValueError("No file name provided for saving decrypted file.")
    with open(decrypted_file_path, 'wb') as f:
        f.write(plaintext)

    print(f'File decrypted and saved as {decrypted_file_path}')
    return decrypted_file_path


# Main method to handle encryption and decryption
def main():
    root = Tk()
    root.withdraw()  # Hide the main window
    action = input("Do you want to encrypt (e) or decrypt (d)?")
    if not action:
        print("No action provided. Exiting.")
        return
    action, action.strip().lower()

    if action == 'e':
        handle_encryption()
    elif action == 'd':
        handle_decryption()

if __name__ == '__main__':
    main()
