from urllib.parse import urlparse
import ipaddress

def validar_url_segura(url):
    url = urlparse(url)
    if url.scheme not in ('http', 'https'):
        return False

    if not url.hostname:
        return False

    if url.hostname.lower() == 'localhost' or url.hostname.lower().endswith('.local'):
        return False
    try:
        ip = ipaddress.ip_address(url.hostname)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return False
    except ValueError: 
        pass
    
    return True