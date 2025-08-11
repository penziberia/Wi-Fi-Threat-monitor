import json
import os

WHITELIST_FILE = 'whitelist.json'

def load_whitelist():
    if os.path.exists(WHITELIST_FILE):
        with open(WHITELIST_FILE, 'r') as f:
            return json.load(f)
    return []

def save_whitelist(whitelist):
    with open(WHITELIST_FILE, 'w') as f:
        json.dump(whitelist, f, indent=2)

def add_device(mac):
    whitelist = load_whitelist()
    if mac not in whitelist:
        whitelist.append(mac)
        save_whitelist(whitelist)

def remove_device(mac):
    whitelist = load_whitelist()
    if mac in whitelist:
        whitelist.remove(mac)
        save_whitelist(whitelist)

def get_all():
    return load_whitelist()
