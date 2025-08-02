import streamlit as st
from scapy.all import rdpcap
from decoder import decode_pcap_packet, decode_hex_frame
import json
import textwrap

st.set_page_config(page_title="Ethernet Frame Decoder + HTTP/DNS + Search", layout="wide")
st.title("📦 Ethernet Frame Decoder + HTTP/DNS + Search")

protocols = [
    "Ether", "IP", "IPv6", "TCP", "UDP", "ICMP",
    "ARP", "DNS", "HTTPRequest", "HTTPResponse"
]
selected_protocols = st.sidebar.multiselect(
    "Show only these protocols (leave empty to show all):", protocols
)
selected_protocols = selected_protocols if selected_protocols else None

search_query = st.sidebar.text_input("🔍 Search inside decoded fields (protocol, field, value)")

def hex_view(data: str, width: int = 32):
    return "\n".join(textwrap.wrap(data, width))

def display_payload(payload):
    if not payload:
        st.warning("No payload available.")
        return

    st.markdown("### 🧬 Payload Info")
    st.write(f"**Payload Size:** {len(payload['Hex']) // 2} bytes")
    
    with st.expander("🔢 Hex View"):
        st.code(hex_view(payload["Hex"]), language='text')

    with st.expander("📜 ASCII View"):
        st.code(payload["ASCII"], language='text')

def matches_search(text, query):
    if not query:
        return True
    return query.lower() in str(text).lower()

def display_layer(layer, query=None):
    # Filter by search query
    if query:
        # Check protocol name
        if not matches_search(layer["Protocol"], query):
            # Check fields keys and values
            found = False
            for k, v in layer["Fields"].items():
                if matches_search(k, query) or matches_search(v, query):
                    found = True
                    break
            # Also check DNSInfo and HTTPInfo
            if "DNSInfo" in layer:
                if any(matches_search(q, query) for q in layer["DNSInfo"].get("Questions", [])) or \
                   any(matches_search(a, query) for a in layer["DNSInfo"].get("Answers", [])):
                    found = True
            if "HTTPInfo" in layer:
                headers = layer["HTTPInfo"].get("Headers", {})
                if any(matches_search(k, query) or matches_search(v, query) for k, v in headers.items()):
                    found = True
                if layer["HTTPInfo"].get("Body") and matches_search(layer["HTTPInfo"]["Body"], query):
                    found = True
            if not found:
                return False
    st.markdown(f"**🔹 Layer {layer['Layer']}: {layer['Protocol']}**")
    st.code(layer["Summary"], language='text')
    for k, v in layer["Fields"].items():
        if query is None or matches_search(k, query) or matches_search(v, query):
            st.write(f"• **{k}**: `{v}`")

    # DNS Info
    if "DNSInfo" in layer:
        dns_info = layer["DNSInfo"]
        st.markdown("**🟢 DNS Questions:**")
        for q in dns_info.get("Questions", []):
            st.write(f"- `{q}`")
        st.markdown("**🔵 DNS Answers:**")
        for a in dns_info.get("Answers", []):
            st.write(f"- `{a}`")

    # HTTP Info
    if "HTTPInfo" in layer:
        http_info = layer["HTTPInfo"]
        st.markdown("**📨 HTTP Headers:**")
        for hk, hv in http_info.get("Headers", {}).items():
            st.write(f"- **{hk}**: `{hv}`")
        if http_info.get("Body"):
            st.markdown("**📄 HTTP Body:**")
            st.code(http_info["Body"], language='text')
    st.markdown("---")
    return True

def display_packet(layers, payload, frame_index, query):
    st.markdown(f"## 📡 Frame #{frame_index + 1}")
    shown_any = False
    for layer in layers:
        if "Error" in layer:
            st.error(layer["Error"])
            return
        if display_layer(layer, query):
            shown_any = True
    if not shown_any:
        st.info("No layers matched your search query.")

    # Show payload if query matches or no query
    if query is None or any(query.lower() in str(payload[k]).lower() for k in payload):
        display_payload(payload)

    export_data = {
        "layers": layers,
        "payload": payload
    }
    json_bytes = json.dumps(export_data, indent=4).encode("utf-8")
    json_filename = f"frame_{frame_index + 1}.json"

    st.download_button(
        label=f"⬇️ Download Frame #{frame_index + 1} as JSON",
        data=json_bytes,
        file_name=json_filename,
        mime="application/json"
    )

tab1, tab2 = st.tabs(["📂 Upload PCAP", "✍️ Paste Hex Dump"])

with tab1:
    pcap_file = st.file_uploader("Upload a PCAP file", type=["pcap", "pcapng"])
    if pcap_file:
        packets = rdpcap(pcap_file)
        st.success(f"Loaded {len(packets)} packets.")
        for i, pkt in enumerate(packets[:10]):
            with st.container():
                layers, payload, _ = decode_pcap_packet(pkt, selected_protocols)
                print (layers)
                display_packet(layers, payload, i, search_query)

with tab2:
    hex_input = st.text_area("Paste Ethernet Frame Hex Dump", height=200,
                             placeholder="e.g. ff ff ff ff ff ff 00 0c 29 3e 5b c6 08 00 ...")
    if hex_input:
        st.subheader("🔍 Decoded Frame")
        layers, payload, _ = decode_hex_frame(hex_input, selected_protocols)
        display_packet(layers, payload, 0, search_query)
