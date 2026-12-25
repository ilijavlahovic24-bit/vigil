# capture/test_capture.py
import os
import sys

# Add project root to sys.path — to work from any folder
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from capture.sniffer import capture, list_interfaces


if __name__ == "__main__":
    iface = sys.argv[1] if len(sys.argv) > 1 else None

    if iface is None:
        print("Available interfaces (NPF device names):")
        ifaces = list_interfaces()
        if ifaces:
            for i, name in enumerate(ifaces):
                print(f"  [{i}] {name}")
        else:
            print(" (none — is Npcap installed?)")
        print("\nUsing: python capture/test_capture.py <iface_name>")
        print("Or: python capture/test_capture.py (default iface)\n")

    print(f"Listening on: {iface or 'default'}... (Ctrl-C to cancel)")
    try:
        for pkt in capture(iface=iface):
            print(pkt)
    except KeyboardInterrupt:
        print("\nAborted")
    except RuntimeError as e:
        print(f"\nError: {e}")
        sys.exit(1)