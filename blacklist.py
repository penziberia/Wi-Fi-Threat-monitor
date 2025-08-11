import json
import os

BLACKLIST_FILE = 'blacklist.json.json'

def load_blacklist():
    if os.path.exists(BLACKLIST_FILE):
        with open(BLACKLIST_FILE, 'r') as f:
            return json.load(f)
    return []

def save_blacklist(blacklist):
    with open(BLACKLIST_FILE, 'w') as f:
        json.dump(blacklist, f, indent=2)

def add_device(mac):
    blacklist = load_blacklist()
    if mac not in blacklist:
        blacklist.append(mac)
        save_blacklist(blacklist)

def remove_device(mac):
    blacklist = load_blacklist()
    if mac in blacklist:
        blacklist.remove(mac)
        save_blacklist(blacklist)

def get_all():
    return load_blacklist()
