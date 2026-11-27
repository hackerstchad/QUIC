self.http.send_headers(
    stream_id=stream_id,
    headers=[
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"localhost:4433"),
        (b":path", b"/")
    ],
    end_stream=True
)
