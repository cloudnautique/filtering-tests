# Concurrency Configuration

This document explains how to control concurrency and threading in the obot-filters application.

## Environment Variables

### Server Concurrency
- `UVICORN_WORKERS` (default: 1) - Number of server worker processes
- `HTTP_POOL_SIZE` (default: 2) - HTTP connection pool size for external requests

### Model Threading  
- `MODEL_MAX_THREADS` (default: 2) - Maximum PyTorch threads for ML model inference

### Logging
- `LOG_LEVEL` (default: INFO) - Logging level (DEBUG, INFO, WARNING, ERROR)

## Recommended Settings

### Development (Single Machine)
```bash
export UVICORN_WORKERS=1
export MODEL_MAX_THREADS=2  
export HTTP_POOL_SIZE=2
export LOG_LEVEL=INFO
```

### Production (Low Memory)
```bash
export UVICORN_WORKERS=1
export MODEL_MAX_THREADS=1
export HTTP_POOL_SIZE=1  
export LOG_LEVEL=WARNING
```

### Production (High Performance)
```bash
export UVICORN_WORKERS=2
export MODEL_MAX_THREADS=4
export HTTP_POOL_SIZE=4
export LOG_LEVEL=WARNING
```

### High-End Hardware (32+ cores, 256+ GB RAM)
```bash
export UVICORN_WORKERS=8
export MODEL_MAX_THREADS=4
export HTTP_POOL_SIZE=8
export LOG_LEVEL=WARNING
```

### Maximum Performance (32+ cores, 256+ GB RAM)
```bash
export UVICORN_WORKERS=16
export MODEL_MAX_THREADS=2
export HTTP_POOL_SIZE=4
export LOG_LEVEL=WARNING
```

## Resource Usage

### Memory Usage
- Each worker loads the full ML model (~500MB-1GB)
- More workers = more memory usage
- Model threads don't significantly impact memory

### CPU Usage
- More model threads = better ML inference performance
- More workers = better request throughput
- Balance based on available CPU cores

### I/O Usage
- Higher HTTP pool size = more concurrent external requests
- Usually keep low (1-4) to be respectful to external APIs

## Example Usage

```bash
# Conservative settings for resource-constrained environment
MODEL_MAX_THREADS=1 HTTP_POOL_SIZE=1 uv run main.py

# High performance settings
MODEL_MAX_THREADS=4 UVICORN_WORKERS=2 HTTP_POOL_SIZE=4 uv run main.py

# Debug mode with verbose logging
LOG_LEVEL=DEBUG MODEL_MAX_THREADS=1 uv run main.py
```

## Monitoring

Watch for these signs of resource issues:
- High memory usage (multiple workers × model size)
- Slow response times (too few threads)
- External API rate limiting (HTTP pool too large)
- CPU saturation (too many threads for available cores)

## Troubleshooting

### Out of Memory
- Reduce `UVICORN_WORKERS` to 1
- Reduce `MODEL_MAX_THREADS` to 1

### Slow Performance  
- Increase `MODEL_MAX_THREADS` (up to CPU cores)
- Consider increasing `UVICORN_WORKERS` if memory allows

### External API Errors
- Reduce `HTTP_POOL_SIZE` to 1
- Add delays between requests if needed