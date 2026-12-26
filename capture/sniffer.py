"""
Windows packet capture using scapy + Npcap.

Requires:
- Npcap installed: https://npcap.com/#download
- pip install scapy
- Run as Administrator (for raw capture)

Scapy captures packets via Npcap (Windows port of libpcap).
We provide the raw bytes (`bytes(scapy_pkt)`) so that the same `parse_frame()`
it works like on Linux - we keep the "learn bytes" approach.
"""

import queue
from typing import Generator, Optional

from core.packet import Packet
from dpi.parser import parse_frame


def list_interfaces():
    """
    Returns the list of available interfaces (NPF device names on Windows).
    """
    try:
        from scapy.all import get_if_list
        return get_if_list()
    except ImportError:
        return []


def capture(iface: Optional[str] = None,
            promisc: bool = True,
            stop_event=None,
            timeout: float = 1.0) -> Generator[Packet, None, None]:
    """
    A generator that yields Packet objects.

    iface: NPF device name (from list_interfaces()) or None = default
    promisc: ignored on Windows (scapy/Npcap catches by default)
    stop_event: threading.Event for graceful stop
    timeout: timeout for queue.get() - for stop_event to be checked periodically
    """
    try:
        from scapy.all import AsyncSniffer, conf
    except ImportError:
        raise ImportError(
            "scapy not installed.\n"
            "run:  pip install scapy\n"
        )

    # If no iface is specified - use the default scapy interface
    if iface is None:
        try:
            iface = conf.iface
        except Exception:
            iface = None

    #Bounded queue - prevents OOM if processing is slow
    raw_queue: queue.Queue = queue.Queue(maxsize=10000)

    def _on_packet(scapy_pkt):
        try:
            raw_queue.put_nowait(bytes(scapy_pkt))
        except queue.Full:
            pass  # backpressure - drop packet
        except Exception:
            pass

    # Start sniffer (raises PermissionError if you are not admin, or OSError if Npcap fails)
    try:
        sniffer = AsyncSniffer(iface=iface, prn=_on_packet, store=False)
        sniffer.start()
    except PermissionError as e:
        raise RuntimeError(
            "Permission denied - run PowerShell as Administrator "
            "(right click -> 'Run as Administrator').\n"
            f"Original: {e}"
        ) from e
    except Exception as e:
        ifaces = list_interfaces()
        iface_info = "\n ".join(ifaces) if ifaces else "(none - is Npcap installed?)"
        raise RuntimeError(
            f"Cannot start capture: {e}\n\n"
            f"Available interfaces:\n {iface_info}\n\n"
            f"Check:\n"
            f" 1. Npcap is installed (https://npcap.com/#download)\n"
            f" 2. PowerShell is run as Administrator\n"
            f" 3. iface is correct NPF device name (or omit for default)"
        ) from e

    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break
            try:
                raw = raw_queue.get(timeout=timeout)
            except queue.Empty:
                continue
            try:
                pkt = parse_frame(raw)
            except Exception:
                continue
            yield pkt
    finally:
        try:
            sniffer.stop()
        except Exception:
            pass