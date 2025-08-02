import json
from scapy.all import Ether
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.http import HTTPRequest, HTTPResponse

def extract_dns_info(dns_layer):
    questions = []
    answers = []
    if dns_layer.qd:
        # qd can be DNSQR or list
        if isinstance(dns_layer.qd, DNSQR):
            qname = dns_layer.qd.qname
            if hasattr(qname, 'decode'):
                questions.append(qname.decode())
            else:
                questions.append(str(qname))
        else:
            for q in dns_layer.qd:
                qname = q.qname
                if hasattr(qname, 'decode'):
                    questions.append(qname.decode())
                else:
                    questions.append(str(qname))
    if dns_layer.an:
        # an can be DNSRR or list
        if isinstance(dns_layer.an, DNSRR):
            answers.append(str(dns_layer.an.rdata))
        else:
            for a in dns_layer.an:
                answers.append(str(a.rdata))
    return questions, answers

def extract_http_info(layer):
    headers = {}
    body = None
    if isinstance(layer, HTTPRequest) or isinstance(layer, HTTPResponse):
        raw = bytes(layer)
        try:
            raw_str = raw.decode('utf-8', errors='replace')
            if "\r\n\r\n" in raw_str:
                hdrs, body = raw_str.split("\r\n\r\n", 1)
                for line in hdrs.split("\r\n")[1:]:  # skip request/status line
                    if ":" in line:
                        key, val = line.split(":", 1)
                        headers[key.strip()] = val.strip()
            else:
                headers = {}
        except Exception:
            headers = {}
    return headers, body

def parse_packet_layers(pkt, filter_protocols=None):
    layer_data = []
    counter = 1
    protocols_found = set()
    
    while pkt:
        layer_name = pkt.__class__.__name__
        protocols_found.add(layer_name)
        
        if filter_protocols and layer_name not in filter_protocols:
            pkt = pkt.payload
            counter += 1
            continue
        
        summary = pkt.summary()
        fields = {k: repr(v) for k, v in pkt.fields.items()}
        
        layer_dict = {
            "Layer": counter,
            "Protocol": layer_name,
            "Summary": summary,
            "Fields": fields,
        }
        
        # Add DNS info if present
        if layer_name == "DNS":
            questions, answers = extract_dns_info(pkt)
            layer_dict["DNSInfo"] = {
                "Questions": questions,
                "Answers": answers
            }
        
        # Add HTTP info if present
        if layer_name in ("HTTPRequest", "HTTPResponse"):
            headers, body = extract_http_info(pkt)
            layer_dict["HTTPInfo"] = {
                "Headers": headers,
                "Body": body
            }
        
        layer_data.append(layer_dict)
        
        if not hasattr(pkt, 'payload') or pkt.payload is None or pkt.payload == b'':
            break
        
        pkt = pkt.payload
        counter += 1
    return layer_data, protocols_found

def extract_payload(packet):
    raw_bytes = bytes(packet)
    payload_hex = raw_bytes.hex()
    try:
        payload_ascii = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in raw_bytes)
    except Exception:
        payload_ascii = '[Non-ASCII Payload]'
    return {
        "Hex": payload_hex,
        "ASCII": payload_ascii
    }

def decode_pcap_packet(packet, filter_protocols=None):
    try:
        if not packet.haslayer(Ether):
            return [{"Error": "Non-Ethernet frame"}], None, set()
        layers, protocols = parse_packet_layers(packet, filter_protocols)
        payload = extract_payload(packet)
        return layers, payload, protocols
    except Exception as e:
        return [{"Error": str(e)}], None, set()

def decode_hex_frame(hex_data, filter_protocols=None):
    try:
        raw_bytes = bytes.fromhex(hex_data.replace(" ", "").replace("\n", ""))
        pkt = Ether(raw_bytes)
        layers, protocols = parse_packet_layers(pkt, filter_protocols)
        payload = extract_payload(pkt)
        return layers, payload, protocols
    except Exception as e:
        return [{"Error": str(e)}], None, set()

def export_to_json(layers, payload, output_path='decoded_frame.json'):
    try:
        export_data = {
            "layers": layers,
            "payload": payload
        }
        with open(output_path, "w") as f:
            json.dump(export_data, f, indent=4)
        return True, output_path
    except Exception as e:
        return False, str(e)
