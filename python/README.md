# GDK Python SDK

The Python distribution is published as `gdkre` and imported as `gdk`:

```bash
pip install gdkre
```

```python
import gdk

print(gdk.__version__)
```

The package lives in `python/gdk/` and is built with Maturin. Use `uv sync`
from this directory to create the development environment.
