# !pip install pycryptodome

import os
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes
from Crypto.Cipher import AES
from base64 import b64decode, b64encode
import json
import os.path
import hashlib
import random
import string
import sys

#PasswordVault is a List of String
# Each string in a password value is of the form: ``username:password:domain''

# Hardcoded intentionally
SALT = "<\n<~\x0e\xeetGR\xfe;\xec \xfc)8"

# encryptFile -> str
def encryptFile(plaintextData,key):
    # plaintextData -> bytes (already encoded)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintextData)

    # Encrypt
    json_k = ['nonce', 'header', 'ciphertext', 'tag']
    json_v = [b64encode(x).decode('utf-8') for x in (cipher.nonce, b"", ciphertext, tag)]

    encryptionResults = json.dumps(dict(zip(json_k, json_v)))
    return encryptionResults

# decryptFile -> str or None
def decryptFile(encryptedJson,key):
    try:
      # Decode
      b64 = json.loads(encryptedJson)
      json_k = ['ciphertext', 'nonce', 'tag']
      json_v = {k: b64decode(b64[k]) for k in json_k}

      # Decrypt
      cipher = AES.new(key, AES.MODE_GCM, nonce=json_v['nonce'])
      plaintext = cipher.decrypt_and_verify(json_v['ciphertext'], json_v['tag'])
      decryptionResults = plaintext.decode('utf-8')

      return decryptionResults
    except Exception as e:
      return None


# computerMasterKey : String -> String of bytes
# Calculates the encryption key from the user password
def computerMasterKey(password):
    encoded_password = password.encode('utf-8')
    salt = SALT.encode('utf-8')
    key = scrypt(encoded_password, salt, key_len=16, N=16384, r=8, p=1)
    return key

# decryptAndReconstructVault -> List[str]
def decryptAndReconstructVault(hashedusername, password):
    key = computerMasterKey(password)
    magicString = '101010101010101010102020202020202020202030303030303030303030\n'

    with open(hashedusername, "r") as file:
        fileread = file.read()

    decodedContent = decryptFile(fileread,key)

    if decodedContent is None:
        raise Exception("Decryption failed or Invalid Password")

    if decodedContent.startswith(magicString):
        decodedContent = decodedContent[len(magicString):]
    else:
      raise Exception("Decryption failed: No magic string")

    passwordvault = []
    for line in decodedContent.splitlines():
        clean_line = line.strip()
        if clean_line:
          passwordvault.append(line)

    return passwordvault

# checkVaultExistenceOrCreate -> Tuple(str, str, str, list)
def checkVaultExistenceOrCreate():
    passwordvault = []
    while True:
        username = input('enter vault username: ')
        password = input('enter vault password: ')

        if username and password:
            break

    hashedusername = hashlib.sha256(username.encode('utf-8')).hexdigest()

    if (os.path.exists(hashedusername)):
        passwordvault = decryptAndReconstructVault(hashedusername,password)

    else:
        print("Password vault not found, creating a new one")
        passwordvault = []

    return username, password, hashedusername, passwordvault

# generatePassword -> str
def generatePassword():
    char_set = string.ascii_letters + string.digits
    result = "".join(random.choice(char_set) for i in range(16))
    return result

# AddPassword -> List[str]
def AddPassword(passwordvault):
    try:
        u = input("Enter username: ")
        p = input("Enter password: ")
        d = input("Enter domain: ")

        if ":" in u or ":" in p or ":" in d:
            print("Error: Fields cannot contain ':'")
            return passwordvault

        for line in passwordvault:
            parts = line.split(':')
            if len(parts) >= 3:
              if parts[2] == d:
                print("Error: Domain already exists")
                return passwordvault

        entry = f"{u}:{p}:{d}"
        passwordvault.append(entry)
        print('Record Entry added')
        return passwordvault
    except Exception as e:
        print(f"Error adding password: {e}")
        return passwordvault

# CreatePassword -> List[str]
def CreatePassword(passwordvault):
    try:
        u = input("Enter username: ")
        d = input("Enter domain: ")

        if ":" in u or ":" in d:
             print("Error: Fields cannot contain ':'")
             return passwordvault

        for line in passwordvault:
            parts = line.split(':')
            if len(parts) >= 3:
              if parts[2] == d:
                print("Error: Domain already exists")
                return passwordvault

        p = generatePassword()
        entry = f"{u}:{p}:{d}"
        passwordvault.append(entry)
        print(f'Record Entry added: {p}')
        return passwordvault
    except Exception as e:
        print(f"Error creating password: {e}")
        return passwordvault

# UpdatePassword -> List[str]
def UpdatePassword(passwordvault):
    try:
        domain_to_update = input("Enter domain to update: ")
        new_vault = []
        found = False

        for line in passwordvault:
            parts = line.split(':')
            if len(parts) >= 3:
                if parts[2] == domain_to_update:
                    new_pass = input(f"Enter new password for {parts[0]}@{domain_to_update}: ")

                    # New entry with updated password
                    line = f"{parts[0]}:{new_pass}:{parts[2]}"
                    found = True
            new_vault.append(line)

        if found:
            print('Record Entry Updated')
            return new_vault
        else:
            print("Domain not found.")
            return passwordvault
    except Exception as e:
        print(f"Error updating password: {e}")
        return passwordvault

# LookupPassword -> None
def LookupPassword(passwordvault):
    try:
        domain_to_find = input("Enter domain to lookup: ")
        found = False

        # Iterate List directly
        for line in passwordvault:
            parts = line.split(':')
            if len(parts) >= 3:
                if parts[2] == domain_to_find:
                    print(f"Entry found: Username: {parts[0]} | Password: {parts[1]}")
                    found = True
        if not found:
            print("Domain not found.")
    except Exception as e:
        print(f"Error looking up password: {e}")

# DeletePassword -> List[str]
def DeletePassword(passwordvault):
    try:
        domain_to_del = input("Enter domain to delete: ")
        new_vault = []
        found = False

        for line in passwordvault:
            parts = line.split(':')
            if len(parts) >= 3:
                if parts[2] == domain_to_del:
                    found = True
                    continue
            new_vault.append(line)

        if found:
            print('Record Entry Deleted')
        else:
            print("Domain not found.")
        return new_vault
    except Exception as e:
        print(f"Error deleting password: {e}")
        return passwordvault

# displayVault -> None
def displayVault(passwordvault):
    print("\n--- Current Vault ---")
    for line in passwordvault:
        print(line)
    print("---------------------\n")

# EncryptVaultAndSave -> None
def EncryptVaultAndSave(passwordvault, password, hashedusername):
    magicString = '101010101010101010102020202020202020202030303030303030303030\n'
    finalString = magicString

    for i in passwordvault:
        record = i + '\n'
        finalString = finalString + record

    finaldbBytes = bytes(finalString, 'utf-8')
    key = computerMasterKey(password)
    finaldbBytesEncrypted = encryptFile(finaldbBytes,key)

    with open(hashedusername, "w") as file:
        file.write(finaldbBytesEncrypted)
    file.close()
    print("Password Vault encrypted and saved to file")


def main():
    username, password, hashedusername, passwordvault = checkVaultExistenceOrCreate()
    while(True):

        print('Password Management')
        print('-----------------------')
        print('-----------------------')
        print('1 - Add password')
        print('2 - Create password')
        print('3 - Update password')
        print('4 - Lookup password')
        print('5 - Delete password')
        print('6 - Display Vault')
        print('7 - Save Vault and Quit')
        choice = input('')


        if choice == ('1'):
            passwordvault = AddPassword(passwordvault)

        elif choice == ('2'):
            passwordvault = CreatePassword(passwordvault)

        elif choice == ('3'):
            passwordvault = UpdatePassword(passwordvault)

        elif choice == ('4'):
            LookupPassword(passwordvault)

        elif choice == ('5'):
            passwordvault = DeletePassword(passwordvault)
        elif choice == ('6'):
            displayVault(passwordvault)

        elif choice == ('7'):
            EncryptVaultAndSave(passwordvault, password, hashedusername)
            quit()
        else:
            print('Invalid choice please try again')

if __name__ == "__main__":
    main()