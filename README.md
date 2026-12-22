# Pickle vs. Safetensors: AI Supply Chain Lab

A minimal Python lab comparing the deserialization behavior of Pickle (`.pkl`, `.pt`, `.bin`) against Safetensors (`.safetensors`).

## Background

Engineering and ML teams routinely pull pre-trained models from public hubs like Hugging Face and load them into cloud environments that have access to internal data and credentials.

Model weight files are often treated as passive data. In practice, Python's `pickle` format is a stack-based virtual machine that executes opcodes during deserialization. Calling `pickle.load()` or standard `torch.load()` on an untrusted file can trigger embedded hooks like `__reduce__`, resulting in arbitrary code execution before the model runs a single inference.

Standard AppSec tooling misses this. SAST scans source code, and SCA checks package dependencies for known CVEs. A malicious model checkpoint is neither; it is an untrusted binary artifact. This falls under OWASP Top 10 for LLM Applications (LLM03:2025 - Supply Chain).

Safetensors addresses this at the format level. A `.safetensors` file contains only an 8-byte header size, a UTF-8 JSON metadata header, and raw tensor bytes. There is no VM and no object reconstruction logic, so code execution on load is not possible. It also supports zero-copy (`mmap`) loading.

## Loading Flow Comparison

```mermaid
flowchart LR
    subgraph Pickle ["Pickle (.pkl / .pt)"]
        A1[External Hub] --> B1[model.pkl]
        B1 --> C1["torch.load() / pickle.load()"]
        C1 --> D1[Pickle VM executes opcodes]
        D1 --> E1["__reduce__ / STACK_GLOBAL / REDUCE"]
        E1 --> F1[Arbitrary Code Execution]
    end

    subgraph Safetensors ["Safetensors (.safetensors)"]
        A2[External Hub] --> B2[model.safetensors]
        B2 --> C2["safetensors.load_file()"]
        C2 --> D2[Read 8-byte size + JSON header]
        D2 --> E2[Map raw tensor bytes]
        E2 --> F2[Weights loaded safely]
    end