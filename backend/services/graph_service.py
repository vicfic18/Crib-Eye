import os
import io
import networkx as nx
from typing import Any, Optional
from datetime import datetime, timezone, timedelta
from elasticsearch import Elasticsearch

# Matplotlib setup
import matplotlib
matplotlib.use('Agg')  # Thread-safe non-interactive backend for web servers
import matplotlib.pyplot as plt

# PyVis setup
from pyvis.network import Network

from services.ecs_pipeline import get_es_client, ES_HOST
ES_SOURCE_INDEX = os.environ.get("ES_SOURCE_INDEX", "ecs-logs")

# Background threading setup
from concurrent.futures import ThreadPoolExecutor
executor = ThreadPoolExecutor(max_workers=1)

# High-frequency or low-fidelity nodes to filter out from graph
NOISY_NODES = {
    "127.0.0.1", "0.0.0.0", "255.255.255.255", 
    "8.8.8.8", "unknown", "system", "svchost.exe",
    "::1"
}

def fetch_graph_logs(
    es: Elasticsearch,
    time_range_hours: int = 24,
    index: str = ES_SOURCE_INDEX,
    max_docs: int = 50_000,
) -> list[dict[str, Any]]:
    """
    Scroll-query the ECS logs index for documents within a time range.
    """
    docs: list[dict] = []
    
    query = {"match_all": {}}
    if time_range_hours > 0:
        now = datetime.now(timezone.utc)
        time_from = (now - timedelta(hours=time_range_hours)).isoformat()
        time_to = now.isoformat()
        query = {
            "bool": {
                "filter": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": time_from,
                                "lte": time_to,
                            }
                        }
                    }
                ]
            }
        }

    docs: list[dict] = []
    
    # Check if index exists to prevent crashes on empty setups
    if not es.indices.exists(index=index):
        return docs

    resp = es.search(
        index=index,
        query=query,
        size=min(max_docs, 5000),
        sort=[{"@timestamp": "asc"}],
        scroll="2m",
    )

    scroll_id = resp.get("_scroll_id")
    hits = resp["hits"]["hits"]
    docs.extend(hit["_source"] for hit in hits)

    while hits and len(docs) < max_docs:
        resp = es.scroll(scroll_id=scroll_id, scroll="2m")
        hits = resp["hits"]["hits"]
        docs.extend(hit["_source"] for hit in hits)

    if scroll_id:
        try:
            es.clear_scroll(scroll_id=scroll_id)
        except Exception:
            pass

    return docs[:max_docs]


def _safe_nested_get(doc: dict, dotted_key: str, default=None):
    """Safely traverse nested dicts with a dotted key path, handling both flat and nested structures."""
    # First, check if the exact dotted key exists (flattened format)
    if dotted_key in doc:
        return doc[dotted_key]

    parts = dotted_key.split(".")
    current = doc
    for part in parts:
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return default
        if current is None:
            return default
    return current


def build_entity_graph(logs: list[dict[str, Any]]) -> nx.DiGraph:
    """
    Constructs a directed graph representing entity interactions.
    """
    G = nx.DiGraph()

    print(f"  [graph_service] Building graph from {len(logs)} logs...")
    if len(logs) > 0:
        print(f"  [graph_service] Sample log keys: {list(logs[0].keys())[:10]}")

    for doc in logs:
        # Extract network connections
        src_ip = _safe_nested_get(doc, "source.ip")
        dst_ip = _safe_nested_get(doc, "destination.ip")
        if src_ip and dst_ip and src_ip not in NOISY_NODES and dst_ip not in NOISY_NODES:
            if G.has_edge(src_ip, dst_ip):
                G[src_ip][dst_ip]['weight'] += 1
            else:
                G.add_edge(src_ip, dst_ip, weight=1, type="network_connection")
                G.nodes[src_ip]['type'] = 'ip'
                G.nodes[dst_ip]['type'] = 'ip'

        # Extract authentications
        user_name = _safe_nested_get(doc, "user.name")
        host_name = _safe_nested_get(doc, "host.name")
        if user_name and host_name and user_name not in NOISY_NODES and host_name not in NOISY_NODES:
            if G.has_edge(user_name, host_name):
                G[user_name][host_name]['weight'] += 1
            else:
                G.add_edge(user_name, host_name, weight=1, type="authentication")
                G.nodes[user_name]['type'] = 'user'
                G.nodes[host_name]['type'] = 'host'

        # Extract process executions
        parent_process = _safe_nested_get(doc, "process.parent.name")
        process_name = _safe_nested_get(doc, "process.name")
        if parent_process and process_name and parent_process not in NOISY_NODES and process_name not in NOISY_NODES:
            if G.has_edge(parent_process, process_name):
                G[parent_process][process_name]['weight'] += 1
            else:
                G.add_edge(parent_process, process_name, weight=1, type="process_execution")
                G.nodes[parent_process]['type'] = 'process'
                G.nodes[process_name]['type'] = 'process'

        # Extract cloud/remote access (User -> IP)
        if user_name and src_ip and user_name not in NOISY_NODES and src_ip not in NOISY_NODES:
            if G.has_edge(user_name, src_ip):
                G[user_name][src_ip]['weight'] += 1
            else:
                G.add_edge(user_name, src_ip, weight=1, type="remote_access")
                G.nodes[user_name]['type'] = 'user'
                G.nodes[src_ip]['type'] = 'ip'
                
        # Extract activity (User -> Event Action)
        event_action = _safe_nested_get(doc, "event.action")
        if user_name and event_action and user_name not in NOISY_NODES and event_action not in NOISY_NODES:
            if G.has_edge(user_name, event_action):
                G[user_name][event_action]['weight'] += 1
            else:
                G.add_edge(user_name, event_action, weight=1, type="activity")
                G.nodes[user_name]['type'] = 'user'
                G.nodes[event_action]['type'] = 'action'

    print(f"  [graph_service] Built graph with {G.number_of_nodes()} nodes and {G.number_of_edges()} edges.")
    if G.number_of_nodes() == 0 and len(logs) > 0:
        print("  [graph_service] WARNING: Graph is empty despite having logs! Check your ECS field mappings.")
        # Print the first document entirely to debug keys
        print("  [graph_service] First document dump details:", str(logs[0])[:500])

    return G


def generate_graph_png(G: nx.DiGraph, entity_filter: Optional[str] = None) -> io.BytesIO:
    """
    Generate a static PNG plot of the graph using matplotlib.
    """
    if entity_filter and entity_filter in G:
        # Create an ego graph centered around the specific node
        G = nx.ego_graph(G, entity_filter, radius=2)
        
    plt.figure(figsize=(12, 10))
    plt.title("Entity Relationship Graph" + (f" (Center: {entity_filter})" if entity_filter else ""))
    
    if G.number_of_nodes() > 0:
        pos = nx.spring_layout(G, k=0.15, iterations=20)
        
        # Color mapping based on node type
        color_map = []
        for node in G:
            n_type = G.nodes[node].get('type', 'unknown')
            if n_type == 'ip':
                color_map.append('skyblue')
            elif n_type == 'user':
                color_map.append('lightgreen')
            elif n_type == 'host':
                color_map.append('lightcoral')
            elif n_type == 'process':
                color_map.append('orange')
            else:
                color_map.append('lightgray')

        nx.draw_networkx_nodes(G, pos, node_size=300, node_color=color_map, alpha=0.8)
        
        if G.number_of_edges() > 0:
            weights = [G[u][v].get('weight', 1) for u, v in G.edges()]
            max_weight = max(weights) if weights else 1
            normalized_weights = [0.5 + 2.5 * (w / max_weight) for w in weights]
            nx.draw_networkx_edges(G, pos, width=normalized_weights, alpha=0.5, edge_color='gray')
            
        nx.draw_networkx_labels(G, pos, font_size=8, font_family='sans-serif')
    
    plt.axis('off')
    
    buf = io.BytesIO()
    plt.savefig(buf, format='png', bbox_inches='tight', dpi=150)
    plt.close()
    
    buf.seek(0)
    return buf


def generate_graph_html(G: nx.DiGraph, entity_filter: Optional[str] = None) -> str:
    """
    Generate an interactive HTML representation using PyVis.
    """
    if entity_filter and entity_filter in G:
        G = nx.ego_graph(G, entity_filter, radius=2)

    net = Network(height="750px", width="100%", bgcolor="#ffffff", font_color="black", directed=True, cdn_resources='in_line')
    
    # Configure physics for better layout of large graphs
    net.force_atlas_2based()
    
    # Add nodes directly with specific colors based on type
    for node, node_data in G.nodes(data=True):
        n_type = node_data.get('type', 'unknown')
        
        # Determine color
        color = "#d3d3d3" # lightgray
        if n_type == 'ip':
            color = "#87ceeb" # skyblue
        elif n_type == 'user':
            color = "#90ee90" # lightgreen
        elif n_type == 'host':
            color = "#f08080" # lightcoral
        elif n_type == 'process':
            color = "#ffa500" # orange
            
        title = f"Entity: {node}<br>Type: {n_type}"
        net.add_node(node, label=str(node), title=title, color=color, group=n_type)
        
    # Add edges directly with logic
    for src, dst, edge_data in G.edges(data=True):
        rel_type = edge_data.get('type', 'unknown')
        weight = edge_data.get('weight', 1)
        title = f"Type: {rel_type}<br>Occurrences: {weight}"
        
        # Scale value slightly for visibility
        net.add_edge(src, dst, value=weight, title=title)
    
    # Generate HTML string (uses embedded resource for portability)
    html_content = net.generate_html()
    return html_content

def background_generate_and_save():
    """
    Background worker that fetches current logs, builds the graph, 
    and saves outputs to a static folder for fast retrieval.
    """
    try:
        os.makedirs("static", exist_ok=True)
        es = get_es_client()
        logs = fetch_graph_logs(es, time_range_hours=0) # Fetch all-time stats for auto-gen cache
        if not logs:
            print("  [graph_service] WARNING: fetch_graph_logs returned 0 logs.")
            return
            
        graph = build_entity_graph(logs)
        if graph.number_of_nodes() == 0:
            return

        # Generate HTML
        html_str = generate_graph_html(graph)
        with open("static/graph.html", "w", encoding="utf-8") as f:
            f.write(html_str)
            
        # Generate PNG
        png_buf = generate_graph_png(graph)
        with open("static/graph.png", "wb") as f:
            f.write(png_buf.getbuffer())
            
        print("  [graph_service] Background graph auto-generation complete.")
    except Exception as e:
        print(f"  [graph_service] Background generation failed: {e}")

def trigger_graph_update():
    """
    Submits the graph generation task to a thread pool to avoid blocking the caller.
    """
    executor.submit(background_generate_and_save)

