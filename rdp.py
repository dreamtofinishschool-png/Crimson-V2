"""Remote Desktop diagnosis. Reads settings only; changes nothing."""
import os, socket


def local_status():
    if os.name != "nt":
        return "Not a Windows computer"
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            edition = winreg.QueryValueEx(k, "EditionID")[0]
        if edition.startswith("Core"):
            return "Windows Home: cannot host Remote Desktop"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Terminal Server") as k:
            denied = winreg.QueryValueEx(k, "fDenyTSConnections")[0]
        return f"{edition}: Remote Desktop is " + ("turned off" if denied else "enabled")
    except OSError:
        return "Could not read Remote Desktop settings"


def diagnose(ip, known_status=None):
    def probe(port):
        try:
            with socket.create_connection((ip, port), timeout=2):
                return "open"
        except ConnectionRefusedError:
            return "refused"
        except OSError:
            return "no answer"

    rdp, agent = probe(3389), probe(8765)
    lines = [f"Remote Desktop port 3389: {rdp}", f"Crimson agent port 8765: {agent}"]
    if known_status:
        lines.append(f"Reported by the target: {known_status}")
    if rdp == "open":
        lines.append("\nRemote Desktop is reachable. A failure now is likely the account or password.")
    else:
        if rdp == "refused":
            lines.append("\nThe computer is reachable but nothing is listening for Remote Desktop.")
        elif agent == "no answer":
            lines.append("\nNo answer on either port: it may be off, on another network, or firewalled.")
        else:
            lines.append("\nThe computer is reachable but the Remote Desktop port does not answer.")
        lines.append("On the target: Settings > System > Remote Desktop (needs Pro, Enterprise or "
                     "Education; Home cannot host). Allow it on Private networks only.\n"
                     "Safe alternative: use 'Connect to PC' for an approved Crimson session.")
    return "\n".join(lines)
