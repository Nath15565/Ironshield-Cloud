import sys
import multiprocessing


if __name__ == "__main__":
    multiprocessing.freeze_support()
    if len(sys.argv) > 1:
        from .cli import main
    else:
        from .app import main
    raise SystemExit(main())
