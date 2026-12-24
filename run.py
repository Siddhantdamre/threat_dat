import os

from app import create_app

app = create_app()


def _warm():
    # Load the flow models in the background so the first upload does not wait for them.
    try:
        from app.flows.analyze import load_model
        load_model()
    except Exception as e:  # missing models are reported on the page when someone uploads
        print(f"flow models not loaded: {e}")

if __name__ == '__main__':
    if os.environ.get("WERKZEUG_RUN_MAIN") or os.environ.get("FLASK_DEBUG") != "1":
        import threading
        threading.Thread(target=_warm, daemon=True).start()
    # Local only by default: Flask's debugger runs code from the browser, so never expose it.
    # Set HOST=0.0.0.0 to serve on a network, and leave FLASK_DEBUG unset when you do.
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1", host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", 5000)))
