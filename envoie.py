
import asyncio
import ssl

from aioquic.asyncio import connect, QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived


class HTTP3Client(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.http = H3Connection(self._quic)
        self.response = asyncio.get_running_loop().create_future()

    def quic_event_received(self, event):

        for http_event in self.http.handle_event(event):

            if isinstance(http_event, HeadersReceived):
                print("En-tetes recus :", http_event.headers)

            elif isinstance(http_event, DataReceived):

                print("Reponse :", http_event.data.decode())

                if http_event.stream_ended:
                    if not self.response.done():
                        self.response.set_result(True)

    async def send_request(self):

        stream_id = self._quic.get_next_available_stream_id()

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

        self.transmit()

        await asyncio.wait_for(self.response, timeout=10)


async def main():

    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"],
        server_name="localhost"
    )

    # Pour tester uniquement avec ton certificat auto-signe.
    # Ne pas utiliser cette option en production.
    configuration.verify_mode = ssl.CERT_NONE

    async with connect(
        "127.0.0.1",
        4433,
        configuration=configuration,
        create_protocol=HTTP3Client
    ) as client:

        print("Connexion QUIC etablie")

        await client.send_request()


if __name__ == "__main__":
    asyncio.run(main())
