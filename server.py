
import asyncio

from aioquic.asyncio import serve, QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.events import ProtocolNegotiated, StreamDataReceived


class HTTP3ServerProtocol(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None

    def quic_event_received(self, event):

        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)

        elif isinstance(event, StreamDataReceived):

            if self.http is None:
                return

            for http_event in self.http.handle_event(event):

                if isinstance(http_event, HeadersReceived):

                    print("Requête HTTP/3 reçue !")
                    print("Stream ID :", http_event.stream_id)

                    self.http.send_headers(
                        stream_id=http_event.stream_id,
                        headers=[
                            (b":status", b"200"),
                            (b"content-type", b"text/plain")
                        ]
                    )

                    self.http.send_data(
                        stream_id=http_event.stream_id,
                        data=b"Bonjour depuis BlackArch !",
                        end_stream=True
                    )

            self.transmit()


async def main():

    configuration = QuicConfiguration(
        alpn_protocols=["h3"],
        is_client=False
    )

    configuration.load_cert_chain(
        "cert.pem",
        "key.pem"
    )

    server = await serve(
        host="0.0.0.0",
        port=4433,
        configuration=configuration,
        create_protocol=HTTP3ServerProtocol
    )

    print("Serveur QUIC / HTTP3 demarre sur UDP 4433")

    try:
        await asyncio.Future()
    finally:
        server.close()


if __name__ == "__main__":
    asyncio.run(main())
