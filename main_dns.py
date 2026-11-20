import base64
import cmd
import glob
import logging
import os
import threading
import urllib.parse
from collections import defaultdict
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from dnslib import DNSRecord, RR, QTYPE, RCODE
from dnslib.server import DNSServer, BaseResolver


def setup_logger():
    os.makedirs("logs", exist_ok=True)
    log_filename = os.path.join("logs", f"dns_{datetime.now().strftime('%Y-%m-%d')}.log")

    logger = logging.getLogger("CustomDNS")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        file_handler = logging.FileHandler(log_filename, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


class MultiZoneResolver(BaseResolver):
    def __init__(self, zone_folder, logger):
        self.zone_folder = zone_folder
        self.logger = logger
        self.lock = threading.RLock()
        self.loaded_files = {}
        self.records_by_name = defaultdict(list)
        self.load_all_zones()

    def _rebuild_index(self):
        new_index = defaultdict(list)
        for records in self.loaded_files.values():
            for rr in records:
                new_index[str(rr.rname).lower()].append(rr)
        self.records_by_name = new_index

    def load_zone(self, filename):
        filepath = filename if os.path.exists(filename) else os.path.join(self.zone_folder, filename)
        if not filepath.endswith(".zone") and not os.path.exists(filepath):
            filepath += ".zone"

        if not os.path.exists(filepath):
            msg = f"Zone file not found: {filepath}"
            self.logger.error(msg)
            return False, msg

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                parsed_records = list(RR.fromZone(f.read()))

            with self.lock:
                self.loaded_files[os.path.abspath(filepath)] = parsed_records
                self._rebuild_index()

            msg = f"Loaded zone: {os.path.basename(filepath)} ({len(parsed_records)} records)"
            self.logger.info(msg)
            return True, msg
        except Exception as e:
            msg = f"Failed to parse {filepath}: {e}"
            self.logger.error(msg)
            return False, msg

    def unload_zone(self, filename):
        target = filename if filename.endswith(".zone") else f"{filename}.zone"

        with self.lock:
            matched_path = None
            for abs_path in self.loaded_files:
                if os.path.basename(abs_path).lower() == os.path.basename(target).lower():
                    matched_path = abs_path
                    break

            if not matched_path:
                return False, f"Zone is not currently loaded: {filename}"

            del self.loaded_files[matched_path]
            self._rebuild_index()

        msg = f"Unloaded zone from memory: {os.path.basename(matched_path)}"
        self.logger.info(msg)
        return True, msg

    def load_all_zones(self):
        os.makedirs(self.zone_folder, exist_ok=True)
        zone_files = glob.glob(os.path.join(self.zone_folder, "*.zone"))

        with self.lock:
            self.loaded_files.clear()
            self.records_by_name.clear()

        if not zone_files:
            self.logger.warning(f"No .zone files found in '{self.zone_folder}'")
            print(f"Warning: No .zone files found in '{self.zone_folder}'")
            return

        for filepath in zone_files:
            _, msg = self.load_zone(filepath)
            print(msg)

    def resolve_query(self, request, client_info, protocol="UDP"):
        """Shared resolution logic used by both UDP and DoH handlers."""
        reply = request.reply()
        qname = str(request.q.qname).lower()
        qtype = request.q.qtype
        qtype_name = QTYPE.get(qtype, str(qtype))

        with self.lock:
            domain_records = list(self.records_by_name.get(qname, []))

        if not domain_records:
            reply.header.rcode = RCODE.NXDOMAIN
            self.logger.info(f"[{protocol}] {client_info} -> {qname} ({qtype_name}) | NXDOMAIN")
            return reply

        answers = []
        for rr in domain_records:
            if rr.rtype == qtype or qtype == QTYPE.ANY:
                reply.add_answer(rr)
                answers.append(str(rr.rdata))

        status = f"NOERROR ({', '.join(answers)})" if answers else "NOERROR (0 matching record types)"
        self.logger.info(f"[{protocol}] {client_info} -> {qname} ({qtype_name}) | {status}")
        return reply

    def resolve(self, request, handler):
        return self.resolve_query(request, handler.client_address, protocol="UDP")


class DoHHandler(BaseHTTPRequestHandler):
    """RFC 8484 compliant DNS-over-HTTPS (GET and POST) handler."""
    resolver = None

    def log_message(self, format, *args):
        # Suppress default HTTP console noise so the CLI shell stays clean
        pass

    def _send_dns_response(self, wire_query):
        try:
            dns_req = DNSRecord.parse(wire_query)
            client_ip = self.headers.get("CF-Connecting-IP", self.client_address[0])
            dns_reply = self.resolver.resolve_query(dns_req, client_ip, protocol="DoH")
            wire_reply = dns_reply.pack()

            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(wire_reply)))
            self.send_header("Cache-Control", "max-age=60")
            self.end_headers()
            self.wfile.write(wire_reply)
        except Exception as e:
            self.resolver.logger.error(f"[DoH] Malformed DNS packet from {self.client_address[0]}: {e}")
            self.send_error(400, "Invalid DNS wireformat query")

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/dns-query":
            self.send_error(404, "Use /dns-query endpoint")
            return

        params = urllib.parse.parse_qs(parsed.query)
        if "dns" not in params:
            self.send_error(400, "Missing 'dns' query parameter")
            return

        try:
            b64_data = params["dns"][0]
            # Restore stripped base64url padding per RFC 8484
            padding = "=" * (-len(b64_data) % 4)
            wire_query = base64.urlsafe_b64decode(b64_data + padding)
            self._send_dns_response(wire_query)
        except Exception:
            self.send_error(400, "Invalid base64url encoding")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path != "/dns-query":
            self.send_error(404, "Use /dns-query endpoint")
            return

        content_type = self.headers.get("Content-Type", "")
        if "application/dns-message" not in content_type:
            self.send_error(415, "Expected Content-Type: application/dns-message")
            return

        content_length = int(self.headers.get("Content-Length", 0))
        wire_query = self.rfile.read(content_length)
        self._send_dns_response(wire_query)


class DNSShell(cmd.Cmd):
    intro = "\nCustom DNS + DoH Shell ready. Type 'help' or '?' to list commands.\n"
    prompt = "dns> "

    def __init__(self, resolver, udp_server, doh_server):
        super().__init__()
        self.resolver = resolver
        self.udp_server = udp_server
        self.doh_server = doh_server

    def do_list(self, arg):
        """List all currently loaded zone files: list"""
        with self.resolver.lock:
            if not self.resolver.loaded_files:
                print("No zones currently loaded.")
                return
            print("\nCurrently Loaded Zones:")
            for path, records in self.resolver.loaded_files.items():
                print(f"  - {os.path.basename(path)} ({len(records)} records)")
            print()

    def do_load(self, arg):
        """Load or reload a zone file: load <filename.zone>"""
        if not arg.strip():
            print("Usage: load <filename.zone>")
            return
        _, msg = self.resolver.load_zone(arg.strip())
        print(msg)

    def do_unload(self, arg):
        """Temporarily unload a zone from memory: unload <filename.zone>"""
        if not arg.strip():
            print("Usage: unload <filename.zone>")
            return
        _, msg = self.resolver.unload_zone(arg.strip())
        print(msg)

    def do_reloadall(self, arg):
        """Reload all .zone files from the zones folder: reloadall"""
        self.resolver.load_all_zones()

    def do_logs(self, arg):
        """Show the last N lines of today's DNS log (default 10): logs [count]"""
        count = int(arg.strip()) if arg.strip().isdigit() else 10
        log_filename = os.path.join("logs", f"dns_{datetime.now().strftime('%Y-%m-%d')}.log")
        if not os.path.exists(log_filename):
            print("No log file found for today yet.")
            return
        with open(log_filename, "r", encoding="utf-8") as f:
            lines = f.readlines()
        print("".join(lines[-count:]))

    def do_exit(self, arg):
        """Stop both UDP and DoH servers and exit: exit"""
        print("Stopping DNS and DoH servers...")
        self.udp_server.stop()
        self.doh_server.shutdown()
        return True

    def do_quit(self, arg):
        """Stop both UDP and DoH servers and exit: quit"""
        return self.do_exit(arg)

if __name__ == "__main__":
    logger = setup_logger()
    resolver = MultiZoneResolver("zones", logger)

    # 1. Start standard UDP DNS Server on port 53
    udp_server = DNSServer(resolver, port=53, address="0.0.0.0", tcp=False)
    udp_server.start_thread()
    logger.info("UDP DNS server started on 0.0.0.0:53")
    print("UDP DNS server running on 0.0.0.0:53")

    # 2. Start HTTP DoH Server on port 8053
    DoHHandler.resolver = resolver
    doh_server = ThreadingHTTPServer(("0.0.0.0", 8053), DoHHandler)
    doh_thread = threading.Thread(target=doh_server.serve_forever, daemon=True)
    doh_thread.start()
    logger.info("DoH server started on http://0.0.0.0:8053")
    print("DoH server running on http://0.0.0.0:8053")

    try:
        DNSShell(resolver, udp_server, doh_server).cmdloop()
    except KeyboardInterrupt:
        print("\nStopping DNS and DoH servers...")
        udp_server.stop()
        doh_server.shutdown()
        doh_server.server_close()