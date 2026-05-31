from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
import argparse

def generateKey():
    #generuje losowy klucz AES-256
    return AESGCM.generate_key(bit_length=256)

def save_key(key, key_file ):
    with open(key_file,'wb') as f:
        f.write(key)

def load_key(key_file):
    with open(key_file,'rb') as f:
        return f.read()

def encrypt_file(input_file, output_file, key_file):
    key = generateKey()
    save_key(key, key_file)

    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    with open(input_file, 'rb') as f:
        plaintext = f.read()

    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    with open(output_file, 'wb') as f:
        f.write(nonce + ciphertext)

    print("plik zostal zaszyfrowany")
    print(f"zaszyfrowany plik: {output_file}")
    print(f"klucz zapisano w pliku: {key_file}")

def decrypt_file(input_file, output_file, key_file):
    key = load_key(key_file)
    aesgcm = AESGCM(key)

    with open(input_file, 'rb') as f:
        data=f.read()

    nonce = data[:12]
    ciphertext = data[12:]
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    with open(output_file, 'wb') as f:
        f.write(plaintext)

    print("plik zostal odszyfrowany")
    print(f"odszyfrowany plik: {output_file}")

def main():
    parser = argparse.ArgumentParser(description="szyfrowanie i odszyfrowanie plikow algorytmem AES-256-GCM")
    parser.add_argument("mode", choices=["encrypt", "decrypt"], help="tryb dzialania: encrypt albo decrypt")
    parser.add_argument("input_file", help="plik wejsciowy")
    parser.add_argument("output_file", help="plik wyjsciowy")
    parser.add_argument("key_file", help="plik z kluczem AES")

    args = parser.parse_args()

    if args.mode == "encrypt":
        encrypt_file(args.input_file, args.output_file, args.key_file)
    elif args.mode == "decrypt":
        decrypt_file(args.input_file, args.output_file, args.key_file)

if __name__ == "__main__":
    main()
