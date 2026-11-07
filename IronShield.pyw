import sys
import multiprocessing


if __name__ == "__main__":
    multiprocessing.freeze_support()
    if len(sys.argv) > 1:
        from ironshield.cli import main
    else:
        from ironshield.app import main
    raise SystemExit(main())
