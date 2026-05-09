
# app.py - System Health Monitor v3
# Features added: background sampler (per-core, gpu, battery, disk io, net speed), history storage (SQLite), endpoints for history and top processes, process whitelist/blacklist, basic boosters (clean temp, clear cache), simple API key protection via env var.

from flask import Flask, jsonify, request, abort
from flask_cors import CORS
import psutil
import platform
import os
import shutil
import time
import datetime
import threading
import json
import sqlite3
import math
import traceback

# Optional imports
try:
    import GPUtil
except Exception:
    GPUtil = None

try:
    import cpuinfo
except Exception:
    cpuinfo = None

# Configuration
API_KEY = os.environ.get('SHM_API_KEY')  # optional API key; if set, endpoints require header X-API-KEY
DB_PATH = os.path.join(os.path.dirname(__file__), 'monitor.db')
HISTORY_MAX = 3600  # keep last 3600 samples in memory (~2 hours if interval=2s)
SAMPLE_INTERVAL = 2  # seconds

app = Flask(__name__)
CORS(app)

# In-memory ring buffer for recent samples
history_lock = threading.Lock()
history = []
last_disk_io = None
last_net_io = None

# Whitelist / blacklist storage
WL_BL_PATH = os.path.join(os.path.dirname(__file__), 'proc_lists.json')
if not os.path.exists(WL_BL_PATH):
    with open(WL_BL_PATH, 'w') as f:
        json.dump({'whitelist': [], 'blacklist': []}, f)

# Initialize SQLite DB (simple storage of aggregated samples)
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS stats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER,
        data TEXT
    )''')
    conn.commit()
    conn.close()

init_db()

# Utility helpers

def require_api_key(fn):
    def wrapper(*args, **kwargs):
        if API_KEY:
            key = request.headers.get('X-API-KEY')
            if not key or key != API_KEY:
                return jsonify({'error': 'Unauthorized'}), 401
        return fn(*args, **kwargs)
    wrapper.__name__ = fn.__name__
    return wrapper


def get_temp_dir():
    if platform.system() == 'Windows':
        return os.environ.get('TEMP', 'C:\\Temp')
    return '/tmp'


def get_cpu_temp():
    try:
        if hasattr(psutil, 'sensors_temperatures'):
            temps = psutil.sensors_temperatures()
            if temps:
                # prefer 'coretemp' then any CPU label
                for key in ('coretemp', 'cpu-thermal', 'cpu_thermal'):
                    if key in temps:
                        entries = temps[key]
                        if entries:
                            return entries[0].current
                # fallback: first entry labelled cpu/package/core
                for name, entries in temps.items():
                    for e in entries:
                        if ('cpu' in e.label.lower()) or ('package' in e.label.lower()) or ('core' in e.label.lower()):
                            return e.current
        return None
    except Exception:
        return None


def get_gpu_info():
    gpus = []
    if GPUtil:
        try:
            for g in GPUtil.getGPUs():
                gpus.append({
                    'name': g.name,
                    'load': round(g.load * 100, 2),
                    'memory_total': g.memoryTotal,
                    'memory_used': g.memoryUsed,
                    'memory_free': g.memoryFree,
                    'temperature': getattr(g, 'temperature', None)
                })
        except Exception:
            pass
    return gpus


def sample_once():
    global last_disk_io, last_net_io
    ts = int(time.time())
    try:
        cpu_percent = psutil.cpu_percent(interval=None)
        per_core = psutil.cpu_percent(interval=None, percpu=True)
        cpu_temp = get_cpu_temp()

        memory = psutil.virtual_memory()
        disk = psutil.disk_usage('/')

        # disk io counters
        disk_io = psutil.disk_io_counters()
        net_io = psutil.net_io_counters()

        # compute rates if last available
        read_rate = None
        write_rate = None
        sent_rate = None
        recv_rate = None

        if last_disk_io:
            elapsed = SAMPLE_INTERVAL
            read_rate = (disk_io.read_bytes - last_disk_io.read_bytes) / elapsed
            write_rate = (disk_io.write_bytes - last_disk_io.write_bytes) / elapsed
        if last_net_io:
            elapsed = SAMPLE_INTERVAL
            sent_rate = (net_io.bytes_sent - last_net_io.bytes_sent) / elapsed
            recv_rate = (net_io.bytes_recv - last_net_io.bytes_recv) / elapsed

        last_disk_io = disk_io
        last_net_io = net_io

        # top processes
        procs = []
        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent']):
            try:
                info = proc.info
                info['cpu_percent'] = round(info.get('cpu_percent') or 0, 2)
                info['memory_percent'] = round(info.get('memory_percent') or 0, 2)
                procs.append(info)
            except Exception:
                continue
        procs_sorted_cpu = sorted(procs, key=lambda x: x['cpu_percent'], reverse=True)[:10]
        procs_sorted_mem = sorted(procs, key=lambda x: x['memory_percent'], reverse=True)[:10]

        gpus = get_gpu_info()
        battery = None
        try:
            batt = psutil.sensors_battery()
            if batt:
                battery = {
                    'percent': batt.percent,
                    'plugged': batt.power_plugged,
                    'secsleft': batt.secsleft
                }
        except Exception:
            battery = None

        uptime = int(time.time() - psutil.boot_time())

        sample = {
            'ts': ts,
            'cpu': {'total': cpu_percent, 'per_core': per_core, 'temp': cpu_temp},
            'memory': {'percent': memory.percent, 'total': memory.total, 'used': memory.used},
            'disk': {'percent': disk.percent, 'total': disk.total, 'used': disk.used, 'read_rate': read_rate, 'write_rate': write_rate},
            'network': {'bytes_sent': net_io.bytes_sent, 'bytes_recv': net_io.bytes_recv, 'sent_rate': sent_rate, 'recv_rate': recv_rate},
            'top_cpu': procs_sorted_cpu,
            'top_mem': procs_sorted_mem,
            'gpus': gpus,
            'battery': battery,
            'uptime': uptime
        }

        # store to memory
        with history_lock:
            history.append(sample)
            if len(history) > HISTORY_MAX:
                history.pop(0)

        # persist aggregated sample to sqlite (as JSON) - keep coarse sampling to reduce DB bloat
        try:
            conn = sqlite3.connect(DB_PATH)
            c = conn.cursor()
            c.execute('INSERT INTO stats (ts, data) VALUES (?, ?)', (ts, json.dumps(sample)))
            conn.commit()
            conn.close()
        except Exception:
            pass

    except Exception:
        traceback.print_exc()


def sampler_loop():
    while True:
        sample_once()
        time.sleep(SAMPLE_INTERVAL)

# Start background sampler
sampler_thread = threading.Thread(target=sampler_loop, daemon=True)
sampler_thread.start()

# --- API Endpoints ---

@app.route('/api/system-info', methods=['GET'])
@require_api_key
def get_system_info():
    try:
        uname = platform.uname()
        cpu_brand = 'N/A'
        if cpuinfo:
            try:
                cpu_brand = cpuinfo.get_cpu_info().get('brand_raw', uname.processor)
            except Exception:
                cpu_brand = uname.processor
        else:
            cpu_brand = uname.processor

        gpus = [g['name'] for g in get_gpu_info()] or []

        bt = datetime.datetime.fromtimestamp(psutil.boot_time())

        return jsonify({
            'system': uname.system,
            'node_name': uname.node,
            'release': uname.release,
            'version': uname.version,
            'machine': uname.machine,
            'processor_arch': uname.processor,
            'cpu_brand': cpu_brand,
            'gpus': gpus,
            'boot_time': bt.strftime('%Y-%m-%d %H:%M:%S')
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/stats', methods=['GET'])
@require_api_key
def get_system_stats():
    # return last sample
    with history_lock:
        if not history:
            return jsonify({'error': 'No data yet'}), 503
        last = history[-1]
    return jsonify(last)


@app.route('/api/history', methods=['GET'])
@require_api_key
def get_history():
    # params: metric (cpu|memory|disk|network|gpu), points
    metric = request.args.get('metric', 'cpu')
    points = int(request.args.get('points', 60))
    with history_lock:
        data = history[-points:]
    out = []
    for s in data:
        if metric == 'cpu':
            out.append({'ts': s['ts'], 'value': s['cpu']['total']})
        elif metric == 'memory':
            out.append({'ts': s['ts'], 'value': s['memory']['percent']})
        elif metric == 'disk_read':
            out.append({'ts': s['ts'], 'value': s['disk']['read_rate'] or 0})
        elif metric == 'disk_write':
            out.append({'ts': s['ts'], 'value': s['disk']['write_rate'] or 0})
        elif metric == 'net_sent':
            out.append({'ts': s['ts'], 'value': s['network']['sent_rate'] or 0})
        elif metric == 'net_recv':
            out.append({'ts': s['ts'], 'value': s['network']['recv_rate'] or 0})
        elif metric == 'gpu':
            # give first GPU load if exists
            val = s['gpus'][0]['load'] if s['gpus'] else 0
            out.append({'ts': s['ts'], 'value': val})
        else:
            out.append({'ts': s['ts'], 'value': None})
    return jsonify(out)


@app.route('/api/processes', methods=['GET'])
@require_api_key
def api_processes():
    # return processes and top lists from latest sample
    with history_lock:
        if not history:
            return jsonify([])
        last = history[-1]
    return jsonify({
        'all': last.get('top_cpu', []),
        'top_cpu': last.get('top_cpu', []),
        'top_mem': last.get('top_mem', [])
    })


@app.route('/api/top', methods=['GET'])
@require_api_key
def api_top():
    with history_lock:
        if not history:
            return jsonify({'top_cpu': [], 'top_mem': []})
        last = history[-1]
    return jsonify({'top_cpu': last['top_cpu'], 'top_mem': last['top_mem']})


@app.route('/api/boost/clean_temp', methods=['POST'])
@require_api_key
def clean_temp_files():
    temp_dir = get_temp_dir()
    if not temp_dir or not os.path.exists(temp_dir):
        return jsonify({'status': 'error', 'message': 'Temporary directory not found.'}), 404
    cleaned_count = 0
    errors_count = 0
    for item in os.listdir(temp_dir):
        item_path = os.path.join(temp_dir, item)
        try:
            if os.path.isfile(item_path) or os.path.islink(item_path):
                os.unlink(item_path)
                cleaned_count += 1
            elif os.path.isdir(item_path):
                shutil.rmtree(item_path)
                cleaned_count += 1
        except Exception:
            errors_count += 1
    return jsonify({'status': 'success', 'message': f'Cleaned {cleaned_count} items. Failed {errors_count}.'})


@app.route('/api/boost/clear_cache', methods=['POST'])
@require_api_key
def clear_cache():
    # best-effort release of memory caches (Linux-specific effect)
    try:
        if platform.system() == 'Linux':
            # write to drop_caches (requires root)
            with open('/proc/sys/vm/drop_caches', 'w') as f:
                f.write('3')
            return jsonify({'status': 'success', 'message': 'Tried to drop caches (Linux).'} )
        else:
            return jsonify({'status': 'not_supported', 'message': 'Clear cache operation is only implemented for Linux in this script.'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@app.route('/api/processes/kill/<int:pid>', methods=['POST'])
@require_api_key
def kill_process(pid):
    try:
        proc = psutil.Process(pid)
        proc.terminate()
        return jsonify({'status': 'success', 'message': f'Process {pid} terminated.'})
    except psutil.NoSuchProcess:
        return jsonify({'status': 'error', 'message': 'Process not found.'}), 404
    except psutil.AccessDenied:
        return jsonify({'status': 'error', 'message': 'Permission denied. Run as admin/root.'}), 403
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


# Process whitelist / blacklist management
@app.route('/api/proc_list', methods=['GET', 'POST', 'DELETE'])
@require_api_key
def proc_list():
    with open(WL_BL_PATH, 'r') as f:
        lists = json.load(f)
    if request.method == 'GET':
        return jsonify(lists)
    data = request.get_json() or {}
    if request.method == 'POST':
        action = data.get('action')
        name = data.get('name')
        if action not in ('whitelist', 'blacklist') or not name:
            return jsonify({'error': 'Invalid payload'}), 400
        if name not in lists[action]:
            lists[action].append(name)
    if request.method == 'DELETE':
        action = data.get('action')
        name = data.get('name')
        if action not in ('whitelist', 'blacklist') or not name:
            return jsonify({'error': 'Invalid payload'}), 400
        if name in lists[action]:
            lists[action].remove(name)
    with open(WL_BL_PATH, 'w') as f:
        json.dump(lists, f)
    return jsonify(lists)


@app.route('/api/alerts/check', methods=['GET'])
@require_api_key
def alerts_check():
    # simple thresholds passed as query params
    cpu_th = float(request.args.get('cpu', 90))
    mem_th = float(request.args.get('mem', 85))
    disk_th = float(request.args.get('disk', 90))
    with history_lock:
        if not history:
            return jsonify({'status': 'no_data'})
        s = history[-1]
    alerts = []
    if s['cpu']['total'] >= cpu_th:
        alerts.append({'type': 'cpu', 'value': s['cpu']['total']})
    if s['memory']['percent'] >= mem_th:
        alerts.append({'type': 'memory', 'value': s['memory']['percent']})
    if s['disk']['percent'] >= disk_th:
        alerts.append({'type': 'disk', 'value': s['disk']['percent']})
    # check blacklist
    with open(WL_BL_PATH, 'r') as f:
        lists = json.load(f)
    running = [p['name'] for p in (s.get('top_cpu') or [])]
    black_present = [p for p in running if p in lists.get('blacklist', [])]
    if black_present:
        alerts.append({'type': 'blacklisted_process', 'processes': black_present})
    return jsonify({'alerts': alerts})


if __name__ == '__main__':
    print('Starting System Health Monitor v3...')
    print('API_KEY set' if API_KEY else 'No API_KEY configured (all endpoints open)')
    app.run(host='0.0.0.0', port=5000, debug=True)
