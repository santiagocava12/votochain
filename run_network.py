"""Levanta una red local de VotoChain con varios nodos interconectados.

    py run_network.py            # 3 nodos en los puertos 5001-5003
    py run_network.py --nodes 4  # 4 nodos
    py run_network.py --reset    # borra cadenas (NO las billeteras) y empieza de cero

Luego abre http://127.0.0.1:5001 en el navegador. Ctrl+C detiene todo.
"""
import argparse
import os
import shutil
import subprocess
import sys
import time

BASE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nodes", type=int, default=3)
    ap.add_argument("--base-port", type=int, default=5001)
    ap.add_argument("--difficulty-bits", type=int, default=18)
    ap.add_argument("--block-time", type=float, default=6.0)
    ap.add_argument("--reset", action="store_true", help="borra las cadenas guardadas")
    args = ap.parse_args()

    data = os.path.join(BASE, "data")
    if args.reset and os.path.isdir(data):
        for d in os.listdir(data):
            if d.startswith("node_"):
                shutil.rmtree(os.path.join(data, d))
        print("Cadenas borradas (las billeteras se conservan).")

    ports = [args.base_port + i for i in range(args.nodes)]
    procs = []
    for p in ports:
        peers = ",".join(f"http://127.0.0.1:{q}" for q in ports if q != p)
        cmd = [sys.executable, "-m", "node.server", "--port", str(p), "--peers", peers,
               "--difficulty-bits", str(args.difficulty_bits), "--block-time", str(args.block_time)]
        procs.append(subprocess.Popen(cmd, cwd=BASE))
        time.sleep(0.3)

    print(f"\nRed VotoChain con {len(ports)} nodos. Interfaz: http://127.0.0.1:{ports[0]}\n"
          "Ctrl+C para detener.\n")
    try:
        while all(p.poll() is None for p in procs):
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    main()
