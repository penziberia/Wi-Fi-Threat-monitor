# state.py

blacklist = set()
whitelist = set()

def add_to_blacklist(mac):
    blacklist.add(mac)
    whitelist.discard(mac)

def add_to_whitelist(mac):
    whitelist.add(mac)
    blacklist.discard(mac)

def remove_from_lists(mac):
    blacklist.discard(mac)
    whitelist.discard(mac)

def is_blacklisted(mac):
    return mac in blacklist

def is_whitelisted(mac):
    return mac in whitelist
