# QUIC & HTTP/3 --- Client / Server avec Python et aioquic

**Laboratoire pratique de Network Engineering, programmation réseau et
cybersécurité sur BlackArch Linux.**

Ce projet montre comment construire un serveur et un client Python qui
communiquent avec **QUIC**, **TLS 1.3** et **HTTP/3**, à l'aide de la
bibliothèque `aioquic`.

> Ce README est un guide de laboratoire. Les certificats auto-signés et
> la désactivation de la vérification TLS sont réservés aux tests
> locaux. Ne les utilisez pas en production.

## Sommaire

1.  [Objectifs](#objectifs)
2.  [Architecture](#architecture)
3.  [Prérequis](#prérequis)
4.  [Installation sur BlackArch](#installation-sur-blackarch)
5.  [Créer le projet](#créer-le-projet)
6.  [Générer le certificat de test](#générer-le-certificat-de-test)
7.  [Créer le serveur HTTP/3](#créer-le-serveur-http3)
8.  [Créer le client HTTP/3](#créer-le-client-http3)
9.  [Lancer et tester](#lancer-et-tester)
10. [Tester entre deux ordinateurs](#tester-entre-deux-ordinateurs)
11. [Observer le trafic avec
    Wireshark](#observer-le-trafic-avec-wireshark)
12. [Comprendre le chemin d'une
    requête](#comprendre-le-chemin-dune-requête)
13. [Dépannage](#dépannage)
14. [Sécurité et publication sur
    GitHub](#sécurité-et-publication-sur-github)
15. [Exercices avancés](#exercices-avancés)

## Objectifs

À la fin de ce laboratoire, vous saurez :

-   créer un serveur QUIC en Python ;
-   créer un client qui établit une connexion QUIC ;
-   envoyer une requête HTTP/3 `GET` ;
-   recevoir et afficher la réponse du serveur ;
-   comprendre le rôle de UDP, QUIC, TLS 1.3 et HTTP/3 ;
-   générer un certificat de test avec OpenSSL ;
-   observer les paquets réseau avec Wireshark.

## Architecture

``` text
+------------------------+             +-------------------------+
|         CLIENT         |             |         SERVEUR         |
|       client.py        |             |        server.py        |
|                        |             |                         |
| Requête HTTP/3 GET /    |             | Réception des événements|
|          |             |             |          |              |
|          v             |             |          v              |
|     Flux QUIC          |             |     Flux QUIC           |
|          |             |             |          |              |
+----------|-------------+             +----------|--------------+
           |                                       ^
           |         QUIC + TLS 1.3                |
           +============ UDP =====================+
                         port 4433
```

**Rôle des composants :**

  Élément     Rôle
  ----------- -------------------------------------------------
  Python      Langage utilisé pour le client et le serveur
  `asyncio`   Gestion des opérations asynchrones
  `aioquic`   Implémentation QUIC et prise en charge HTTP/3
  UDP         Transport des datagrammes
  QUIC        Connexion sécurisée et flux multiplexés
  TLS 1.3     Authentification et chiffrement de la connexion
  HTTP/3      Format des requêtes et réponses
  OpenSSL     Création et inspection des certificats
  Wireshark   Capture et analyse du trafic

## Prérequis

-   BlackArch Linux ou une distribution compatible Arch Linux ;
-   accès à un terminal ;
-   Python 3 ;
-   OpenSSL ;
-   une connexion réseau pour installer les paquets ;
-   Wireshark, facultatif pour l'analyse.

## Installation sur BlackArch

Mettez à jour le système :

``` bash
sudo pacman -Syu
```

Installez Python, OpenSSL et les certificats CA :

``` bash
sudo pacman -S python openssl ca-certificates ca-certificates-utils ca-certificates-mozilla
```

Actualisez le magasin de certificats :

``` bash
sudo update-ca-trust
```

Installez Wireshark si vous souhaitez analyser les paquets :

``` bash
sudo pacman -S wireshark-qt
```

Selon la configuration de BlackArch, le paquet `python-aioquic` peut
être disponible :

``` bash
sudo pacman -S python-aioquic
```

Si ce paquet n'est pas disponible, utilisez un environnement virtuel
Python. Cette méthode évite de modifier l'environnement Python géré par
le système :

``` bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install aioquic
```

Vérifiez l'installation :

``` bash
python -c "import aioquic; print('aioquic est installé')"
```

> Si vous utilisez l'environnement virtuel, activez-le avec
> `source .venv/bin/activate` dans chaque nouveau terminal avant de
> lancer les scripts.

## Créer le projet

Créez un dossier et entrez dedans :

``` bash
mkdir serveur-quic
cd serveur-quic
```

Créez les deux fichiers Python :

``` bash
touch server.py client.py
```

Structure attendue :

``` text
serveur-quic/
├── server.py
├── client.py
├── cert.pem
├── key.pem
└── .venv/             # si vous utilisez un environnement virtuel
```

Vous pouvez ouvrir les fichiers avec Geany :

``` bash
geany server.py
```

ou :

``` bash
geany client.py
```

## Générer le certificat de test

QUIC utilise TLS pour sécuriser la connexion. Pour un test local, créez
un certificat auto-signé et une clé privée avec OpenSSL.

Exécutez cette commande **dans le terminal**, depuis le dossier
`serveur-quic` :

``` bash
openssl req -x509 -newkey rsa:2048 \
  -keyout key.pem \
  -out cert.pem \
  -days 365 \
  -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

Vérifiez les fichiers :

``` bash
ls -l cert.pem key.pem
```

Inspectez le certificat :

``` bash
openssl x509 -in cert.pem -text -noout
```

Vérifiez la clé :

``` bash
openssl pkey -in key.pem -check
```

-   `cert.pem` contient le certificat présenté par le serveur.
-   `key.pem` contient la clé privée du serveur. **Ne la partagez
    jamais.**
-   Le certificat auto-signé n'est pas automatiquement reconnu comme
    fiable par les autres machines.

## Créer le serveur HTTP/3

Placez le code suivant dans `server.py` :

``` python
import asyncio

from aioquic.asyncio import serve, QuicConnectionProtocol
from aioquic.quic.configuration import QuicConfiguration
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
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
                    print("Requête HTTP/3 reçue")
                    print("Stream ID :", http_event.stream_id)
                    print("En-têtes :", http_event.headers)

                    self.http.send_headers(
                        stream_id=http_event.stream_id,
                        headers=[
                            (b":status", b"200"),
                            (b"content-type", b"text/plain; charset=utf-8"),
                        ],
                    )

                    self.http.send_data(
                        stream_id=http_event.stream_id,
                        data=b"Bonjour depuis le serveur QUIC !",
                        end_stream=True,
                    )

            self.transmit()


async def main():
    configuration = QuicConfiguration(
        alpn_protocols=["h3"],
        is_client=False,
    )

    configuration.load_cert_chain("cert.pem", "key.pem")

    server = await serve(
        host="0.0.0.0",
        port=4433,
        configuration=configuration,
        create_protocol=HTTP3ServerProtocol,
    )

    print("Serveur QUIC / HTTP/3 en écoute sur UDP 4433")

    try:
        await asyncio.Future()
    finally:
        server.close()


if __name__ == "__main__":
    asyncio.run(main())
```

**Explication du serveur :**

-   `QuicConfiguration` configure QUIC et annonce le protocole
    applicatif `h3`.
-   `load_cert_chain()` charge le certificat et la clé privée.
-   `serve()` démarre le serveur QUIC.
-   `create_protocol` indique la classe qui traite les événements de la
    connexion.
-   `ProtocolNegotiated` signale que la négociation du protocole est
    terminée.
-   `H3Connection` interprète les événements HTTP/3.
-   `HeadersReceived` indique que les en-têtes d'une requête HTTP/3 ont
    été reçus.
-   `send_headers()` prépare les en-têtes de réponse.
-   `send_data()` envoie le corps de la réponse.
-   `transmit()` demande à aioquic d'émettre les paquets QUIC générés.

## Créer le client HTTP/3

Placez le code suivant dans `client.py` :

``` python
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
                print("En-têtes reçus :", http_event.headers)

            elif isinstance(http_event, DataReceived):
                print("Réponse :", http_event.data.decode("utf-8", errors="replace"))

                if http_event.stream_ended and not self.response.done():
                    self.response.set_result(True)

    async def send_request(self):
        stream_id = self._quic.get_next_available_stream_id()

        self.http.send_headers(
            stream_id=stream_id,
            headers=[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"localhost:4433"),
                (b":path", b"/"),
            ],
            end_stream=True,
        )

        self.transmit()
        await asyncio.wait_for(self.response, timeout=10)


async def main():
    configuration = QuicConfiguration(
        is_client=True,
        alpn_protocols=["h3"],
        server_name="localhost",
    )

    # LABORATOIRE LOCAL UNIQUEMENT :
    # cette option désactive la vérification du certificat serveur.
    # En production, configurez une validation TLS correcte.
    configuration.verify_mode = ssl.CERT_NONE

    async with connect(
        "127.0.0.1",
        4433,
        configuration=configuration,
        create_protocol=HTTP3Client,
    ) as client:
        print("Connexion QUIC établie")
        await client.send_request()


if __name__ == "__main__":
    asyncio.run(main())
```

**Explication du client :**

-   `connect()` initie la connexion vers le serveur.
-   `H3Connection()` prépare la couche HTTP/3.
-   `get_next_available_stream_id()` obtient un identifiant de flux
    QUIC.
-   `send_headers()` construit les en-têtes de la requête HTTP/3.
-   `:method = GET` demande une ressource.
-   `:scheme = https` indique le schéma HTTPS.
-   `:authority` indique l'autorité ciblée.
-   `:path = /` demande le chemin racine.
-   `transmit()` demande l'émission des paquets générés.
-   `HeadersReceived` et `DataReceived` permettent de traiter la
    réponse.

## Lancer et tester

### Terminal 1 --- Démarrer le serveur

Depuis le dossier du projet :

``` bash
python server.py
```

Résultat attendu :

``` text
Serveur QUIC / HTTP/3 en écoute sur UDP 4433
```

Laissez ce terminal ouvert.

### Terminal 2 --- Démarrer le client

Dans un deuxième terminal, entrez dans le dossier du projet. Si vous
utilisez un environnement virtuel, activez-le :

``` bash
source .venv/bin/activate
```

Puis lancez :

``` bash
python client.py
```

Résultat attendu côté client :

``` text
Connexion QUIC établie
En-têtes reçus : [...]
Réponse : Bonjour depuis le serveur QUIC !
```

Résultat attendu côté serveur :

``` text
Requête HTTP/3 reçue
Stream ID : 0
En-têtes : [...]
```

Les détails exacts des en-têtes et les identifiants de flux peuvent
varier.

### Vérifier l'écoute UDP

Dans un troisième terminal :

``` bash
ss -lunp | grep 4433
```

Cette commande permet de vérifier que le serveur écoute sur le port UDP
4433.

## Tester entre deux ordinateurs

Commencez par faire fonctionner le test local. Ensuite, connectez les
deux ordinateurs au même réseau local.

### Sur l'ordinateur serveur

Trouvez son adresse IP :

``` bash
hostname -I
```

Exemple fictif :

``` text
192.168.1.25
```

Lancez le serveur :

``` bash
python server.py
```

Le serveur écoute sur `0.0.0.0`, donc sur les interfaces réseau
disponibles.

### Sur l'ordinateur client

Installez Python et `aioquic`, puis copiez `client.py` sur cet
ordinateur.

Dans `client.py`, remplacez l'adresse de connexion :

``` python
"127.0.0.1"
```

par l'adresse IP du serveur, par exemple :

``` python
"192.168.1.25"
```

Adaptez également `server_name` et `:authority` au nom présent dans le
certificat du serveur. Pour un test sécurisé, le client doit faire
confiance au certificat ou à l'autorité qui l'a signé. Ne conservez pas
`ssl.CERT_NONE` pour un réseau réel.

### Autoriser UDP 4433

Si UFW est installé et utilisé :

``` bash
sudo ufw allow 4433/udp
```

Vérifiez aussi les règles du pare-feu réellement actif sur votre
système. Les deux machines doivent pouvoir communiquer sur le réseau.

## Observer le trafic avec Wireshark

Installez Wireshark si nécessaire :

``` bash
sudo pacman -S wireshark-qt
```

Lancez Wireshark et sélectionnez l'interface réseau utilisée.

Utilisez le filtre d'affichage :

``` text
udp.port == 4433
```

Vous pourrez observer les datagrammes UDP et les paquets QUIC associés à
cette communication.

**À retenir :** QUIC chiffre les données avec TLS. Le contenu HTTP/3 ne
sera donc pas nécessairement lisible directement dans la capture. Pour
l'inspecter, il faut configurer la journalisation des secrets TLS côté
client et importer le fichier de secrets dans Wireshark.

## Comprendre le chemin d'une requête

1.  Le client appelle `connect()` pour initier une connexion QUIC.
2.  QUIC et TLS effectuent les négociations nécessaires.
3.  Le client obtient un identifiant de flux.
4.  HTTP/3 construit une requête avec ses pseudo-en-têtes.
5.  `send_headers()` prépare la trame HTTP/3.
6.  `transmit()` demande à aioquic d'émettre les paquets générés.
7.  Le serveur reçoit les événements QUIC.
8.  `H3Connection.handle_event()` interprète les événements HTTP/3.
9.  Le serveur prépare les en-têtes et le corps de la réponse.
10. Le client reçoit et affiche la réponse.

## Dépannage

### `ModuleNotFoundError: No module named 'aioquic'`

Activez l'environnement virtuel et installez aioquic :

``` bash
source .venv/bin/activate
python -m pip install aioquic
```

### `FileNotFoundError: cert.pem`

Vérifiez que vous êtes dans le bon dossier :

``` bash
pwd
ls -l cert.pem key.pem
```

### `Address already in use`

Un autre programme utilise déjà le port UDP 4433. Vérifiez :

``` bash
ss -lunp | grep 4433
```

Arrêtez proprement l'ancien serveur avant de relancer le programme.

### Le client n'arrive pas à se connecter

Vérifiez les points suivants :

-   le serveur est démarré ;
-   l'adresse IP est correcte ;
-   le port utilisé est bien UDP 4433 ;
-   le pare-feu autorise UDP 4433 ;
-   le client et le serveur utilisent le même port ;
-   le certificat et le nom de serveur correspondent à la configuration
    TLS.

### Le client affiche un délai d'attente

Vérifiez d'abord les journaux du serveur et la capture Wireshark. Un
délai d'attente peut venir d'un problème réseau, d'une négociation qui
échoue ou d'une réponse qui n'arrive pas.

## Sécurité et publication sur GitHub

Créez un fichier `.gitignore` à la racine :

``` gitignore
.venv/
__pycache__/
*.pyc
key.pem
.env
```

Ne publiez jamais votre clé privée `key.pem`.

Pour une utilisation réelle :

-   activez la vérification du certificat côté client ;
-   utilisez un certificat valide pour le nom DNS du serveur ;
-   protégez les clés privées et limitez leurs permissions ;
-   gérez les erreurs et les délais d'attente ;
-   contrôlez les accès réseau ;
-   mettez à jour les dépendances ;
-   évitez d'exposer inutilement le serveur sur Internet.

## Exercices avancés

### Niveau 1 --- Requêtes HTTP/3

-   Modifier le chemin demandé (`:path`).
-   Ajouter des en-têtes HTTP.
-   Tester plusieurs requêtes.
-   Afficher les codes de réponse.

### Niveau 2 --- Flux QUIC

-   Créer plusieurs flux.
-   Comparer leurs identifiants.
-   Étudier le multiplexage.
-   Observer le comportement lors de pertes de paquets.

### Niveau 3 --- Sécurité

-   Configurer une validation TLS correcte.
-   Comprendre les certificats et les autorités de certification.
-   Étudier TLS 1.3.
-   Protéger les clés privées.

### Niveau 4 --- Développement

-   Ajouter des routes HTTP/3.
-   Envoyer et recevoir du JSON.
-   Construire une petite API.
-   Gérer plusieurs clients.
-   Ajouter des journaux et une gestion des erreurs.

### Niveau 5 --- Analyse réseau

-   Capturer les paquets QUIC avec Wireshark.
-   Comparer QUIC et TCP.
-   Étudier les différences entre HTTP/2 et HTTP/3.
-   Observer les effets de la latence et de la perte de paquets.

## Conclusion

Ce laboratoire permet de passer de la théorie à la pratique et de
comprendre comment les données sont préparées, transportées, sécurisées,
reçues et traitées dans une communication réseau moderne.

**Apprendre en construisant. Comprendre en expérimentant.**

**Technologies :** Python · aioquic · QUIC · HTTP/3 · UDP · TLS 1.3 ·
OpenSSL · Wireshark · BlackArch Linux.
