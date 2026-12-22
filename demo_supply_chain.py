import io
import json
import pickle
import pickletools
import struct
import numpy as np
from safetensors.numpy import load_file, save_file

PICKLE_FILE = "model_demo.pkl"
SAFETENSORS_FILE = "model_demo.safetensors"


# ==============================================================================
# PART 1: Create a benign Pickle file demonstrating the __reduce__ risk
# ==============================================================================
class DemoModelWeights:
    """
    Simulates a model weights object containing a __reduce__ hook.
    Uses a completely harmless built-in (print) purely for static analysis demo.
    """
    def __reduce__(self):
        return (print, ("[SIMULATED RCE] Arbitrary code would execute on pickle.load()!",))


def create_demo_pickle(filepath: str) -> None:
    payload = {
        "layer_1_weights": [0.12, -0.45, 0.89],
        "metadata_hook": DemoModelWeights(),
    }
    with open(filepath, "wb") as f:
        pickle.dump(payload, f)


# ==============================================================================
# PART 2: Safe Static Analysis of Pickle (NO pickle.load() / NO execution)
# ==============================================================================
def static_scan_pickle(filepath: str) -> None:
    print("=" * 72)
    print(" [1] STATIC ANALYSIS OF PICKLE MODEL (model_demo.pkl)")
    print("     Method: pickletools.genops() & pickletools.dis() — ZERO EXECUTION")
    print("=" * 72)

    dangerous_opcodes = {"GLOBAL", "STACK_GLOBAL", "REDUCE", "BUILD", "INST", "OBJ"}
    findings = []

    with open(filepath, "rb") as f:
        data = f.read()

    for opcode, arg, pos in pickletools.genops(data):
        if opcode.name in dangerous_opcodes:
            findings.append((pos, opcode.name, arg))

    print("\n[!] Disassembled Opcodes (excerpt):")
    dis_output = io.StringIO()
    pickletools.dis(data, out=dis_output)
    for line in dis_output.getvalue().splitlines():
        marker = "  <-- [RISK]" if any(op in line for op in dangerous_opcodes) else ""
        print(f"    {line}{marker}")

    print("\n[!] Security Gate Verdict: BLOCKED")
    print(f"    Detected {len(findings)} high-risk deserialization opcode(s):")
    for pos, name, arg in findings:
        print(f"    - Offset {pos:3d}: {name:<12} | Arg: {arg}")
    print("    -> File is NOT passive data; it contains executable VM instructions.\n")


# ==============================================================================
# PART 3: Safe Alternative — Safetensors (JSON Header + Raw Tensor Bytes)
# ==============================================================================
def demo_safetensors(filepath: str) -> None:
    print("=" * 72)
    print(" [2] SAFE ALTERNATIVE: SAFETENSORS FORMAT (model_demo.safetensors)")
    print("     Structure: 8-byte Header Size + UTF-8 JSON Header + Raw Bytes")
    print("=" * 72)

    # Save equivalent model weights as safetensors
    tensors = {
        "layer_1.weights": np.array([[0.12, -0.45, 0.89], [0.33, 0.71, -0.22]], dtype=np.float32),
        "layer_1.bias": np.array([0.05, -0.10], dtype=np.float32),
    }
    save_file(tensors, filepath, metadata={"format": "pt", "governance_status": "approved"})

    # Inspect raw binary header directly (pure JSON metadata, zero opcodes)
    with open(filepath, "rb") as f:
        header_size = struct.unpack("<Q", f.read(8))[0]
        header_json = json.loads(f.read(header_size).decode("utf-8"))

    print(f"\n[+] Raw JSON Header ({header_size} bytes):")
    print(json.dumps(header_json, indent=4))

    # Safely load tensors back into memory
    loaded = load_file(filepath)
    print("\n[+] Safely Loaded Tensors:")
    for name, arr in loaded.items():
        print(f"    - {name:<16} | shape={arr.shape} | dtype={arr.dtype}")

    print("\n[+] Security Gate Verdict: APPROVED (Secure by Design)")
    print("    -> Pure data & JSON metadata only. Arbitrary code execution is impossible.")
    print("=" * 72)


if __name__ == "__main__":
    create_demo_pickle(PICKLE_FILE)
    static_scan_pickle(PICKLE_FILE)
    demo_safetensors(SAFETENSORS_FILE)