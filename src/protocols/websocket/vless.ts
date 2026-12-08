import { isValidUUID } from '@common';
import {
    safeCloseTcpSocket,
    handleTCPOutBound,
    makeReadableWebSocketStream,
    WS_READY_STATE_OPEN
} from './common';

export async function VlOverWSHandler(request: Request): Promise<Response> {
    const webSocketPair = new WebSocketPair();
    const [client, webSocket] = Object.values(webSocketPair);
    webSocket.accept();
    webSocket.binaryType = 'arraybuffer';

    let address = "";
    let portWithRandomLog = "";

    const log = (info: string, event?: string) => {
        console.log(`[${address}:${portWithRandomLog}] ${info}`, event || "");
    };

    const earlyDataHeader = request.headers.get("sec-websocket-protocol") || "";
    const readableWebSocketStream = makeReadableWebSocketStream(webSocket, earlyDataHeader, log);

    let remoteSocketWapper: { value: Socket | null } = { value: null };
    let udpStreamWrite: any = null;
    let isDns = false;

    const writableStream = new WritableStream({
        async write(chunk) {
            if (isDns && udpStreamWrite) {
                return udpStreamWrite(chunk);
            }

            if (remoteSocketWapper.value) {
                const writer = remoteSocketWapper.value.writable.getWriter();
                await writer.write(chunk);
                writer.releaseLock();
                return;
            }

            const { userID } = globalThis.globalConfig;
            const {
                hasError,
                message,
                portRemote = 443,
                addressRemote = "",
                rawDataIndex,
                VLVersion = new Uint8Array([0, 0]),
                isUDP,
            } = parseVlHeader(chunk, userID!);

            address = addressRemote;
            portWithRandomLog = `${portRemote}--${Math.random()} ${isUDP ? "udp " : "tcp "} `;

            if (hasError) {
                throw new Error(message);
            }

            const VLResponseHeader = new Uint8Array([VLVersion[0], 0]);
            const rawClientData = chunk.slice(rawDataIndex);

            if (isUDP) {
                if (portRemote === 53) {
                    isDns = true;
                    const { write } = await handleUDPOutBound(webSocket, VLResponseHeader, log);
                    udpStreamWrite = write;
                    await udpStreamWrite(rawClientData);
                    return;
                } else {
                    throw new Error("UDP proxy only enable for DNS which is port 53");
                }
            }

            await handleTCPOutBound(
                remoteSocketWapper,
                addressRemote,
                portRemote,
                rawClientData,
                webSocket,
                VLResponseHeader,
                log
            );
        },
        close() {
            safeCloseTcpSocket(remoteSocketWapper.value);
        },
        abort(reason) {
            log(`readableWebSocketStream is abort`, JSON.stringify(reason));
        },
    });

    readableWebSocketStream
        .pipeTo(writableStream)
        .catch(error => {
            log("readableWebSocketStream pipeTo error", error);
            safeCloseTcpSocket(remoteSocketWapper.value);
        });

    return new Response(null, {
        status: 101,
        webSocket: client,
    });
}

function parseVlHeader(VLBuffer: ArrayBuffer, userID: string) {
    const bytes = new Uint8Array(VLBuffer);
    if (bytes.byteLength < 24) {
        return { hasError: true, message: "invalid data" };
    }

    const version = bytes.slice(0, 1);
    let parsedUserID = "";
    try {
        parsedUserID = stringify(bytes.slice(1, 17));
    } catch {
        return { hasError: true, message: "invalid user" };
    }
    if (parsedUserID !== userID) {
        return { hasError: true, message: "invalid user" };
    }

    const optLength = bytes[17];
    const commandIndex = 18 + optLength;
    if (commandIndex + 3 >= bytes.byteLength) {
        return { hasError: true, message: "truncated VLESS command or port" };
    }

    const command = bytes[commandIndex];
    let isUDP = false;
    if (command === 1) {
        isUDP = false;
    } else if (command === 2) {
        isUDP = true;
    } else {
        return {
            hasError: true,
            message: `command ${command} is not supported, command 01-tcp,02-udp,03-mux`,
        };
    }

    const portIndex = commandIndex + 1;
    const portRemote = new DataView(VLBuffer).getUint16(portIndex);
    if (portRemote === 0) {
        return { hasError: true, message: "invalid destination port" };
    }

    const addressTypeIndex = portIndex + 2;
    if (addressTypeIndex >= bytes.byteLength) {
        return { hasError: true, message: "missing address type" };
    }

    const addressType = bytes[addressTypeIndex];
    let addressValueIndex = addressTypeIndex + 1;
    let addressLength = 0;
    let addressValue = "";

    switch (addressType) {
        case 1:
            addressLength = 4;
            break;
        case 2:
            if (addressValueIndex >= bytes.byteLength) {
                return { hasError: true, message: "missing domain length" };
            }
            addressLength = bytes[addressValueIndex];
            addressValueIndex += 1;
            if (addressLength === 0) {
                return { hasError: true, message: "empty domain" };
            }
            break;
        case 3:
            addressLength = 16;
            break;
        default:
            return { hasError: true, message: `invalid addressType is ${addressType}` };
    }

    if (addressValueIndex + addressLength > bytes.byteLength) {
        return { hasError: true, message: "truncated destination address" };
    }

    if (addressType === 1) {
        addressValue = Array.from(bytes.slice(addressValueIndex, addressValueIndex + addressLength)).join(".");
    } else if (addressType === 2) {
        addressValue = new TextDecoder().decode(bytes.slice(addressValueIndex, addressValueIndex + addressLength));
    } else {
        const dataView = new DataView(VLBuffer, addressValueIndex, addressLength);
        const ipv6 = [];
        for (let i = 0; i < 8; i++) ipv6.push(dataView.getUint16(i * 2).toString(16));
        addressValue = ipv6.join(":");
    }

    if (!addressValue) {
        return { hasError: true, message: `addressValue is empty, addressType is ${addressType}` };
    }

    return {
        hasError: false,
        addressRemote: addressValue,
        addressType,
        portRemote,
        rawDataIndex: addressValueIndex + addressLength,
        VLVersion: version,
        isUDP,
    };
}

function unsafeStringify(arr: Uint8Array, offset = 0) {
    const byteToHex: string[] = [];

    for (let i = 0; i < 256; ++i) {
        byteToHex.push((i + 256).toString(16).slice(1));
    }

    return (
        byteToHex[arr[offset + 0]] +
        byteToHex[arr[offset + 1]] +
        byteToHex[arr[offset + 2]] +
        byteToHex[arr[offset + 3]] +
        "-" +
        byteToHex[arr[offset + 4]] +
        byteToHex[arr[offset + 5]] +
        "-" +
        byteToHex[arr[offset + 6]] +
        byteToHex[arr[offset + 7]] +
        "-" +
        byteToHex[arr[offset + 8]] +
        byteToHex[arr[offset + 9]] +
        "-" +
        byteToHex[arr[offset + 10]] +
        byteToHex[arr[offset + 11]] +
        byteToHex[arr[offset + 12]] +
        byteToHex[arr[offset + 13]] +
        byteToHex[arr[offset + 14]] +
        byteToHex[arr[offset + 15]]
    ).toLowerCase();
}

function stringify(arr: Uint8Array, offset = 0) {
    const uuid = unsafeStringify(arr, offset);

    if (!isValidUUID(uuid)) {
        throw TypeError("Stringified UUID is invalid");
    }

    return uuid;
}

async function handleUDPOutBound(webSocket: WebSocket, VLResponseHeader: Uint8Array<ArrayBuffer>, log: Function) {
    let isVLHeaderSent = false;

    const transformStream = new TransformStream({
        start(_controller) { },
        transform(chunk, controller) {
            for (let index = 0; index < chunk.byteLength;) {
                if (index + 2 > chunk.byteLength) {
                    throw new Error("truncated UDP packet length");
                }
                const udpPakcetLength = new DataView(chunk, index, 2).getUint16(0);
                const packetStart = index + 2;
                const packetEnd = packetStart + udpPakcetLength;
                if (packetEnd > chunk.byteLength) {
                    throw new Error("truncated UDP packet payload");
                }
                controller.enqueue(new Uint8Array(chunk.slice(packetStart, packetEnd)));
                index = packetEnd;
            }
        },
        flush(_controller) { },
    });

    transformStream.readable
        .pipeTo(
            new WritableStream({
                async write(chunk) {
                    const resp = await fetch("https://cloudflare-dns.com/dns-query", {
                        method: "POST",
                        headers: {
                            "content-type": "application/dns-message",
                        },
                        body: chunk
                    });

                    const dnsQueryResult = await resp.arrayBuffer();
                    const udpSize = dnsQueryResult.byteLength;
                    const udpSizeBuffer = new Uint8Array([(udpSize >> 8) & 0xff, udpSize & 0xff]);

                    if (webSocket.readyState === WS_READY_STATE_OPEN) {
                        log(`doh success and dns message length is ${udpSize}`);

                        if (isVLHeaderSent) {
                            webSocket.send(await new Blob([udpSizeBuffer, dnsQueryResult]).arrayBuffer());
                        } else {
                            webSocket.send(await new Blob([VLResponseHeader, udpSizeBuffer, dnsQueryResult]).arrayBuffer());
                            isVLHeaderSent = true;
                        }
                    }
                },
            })
        )
        .catch((error) => {
            log("dns udp has error" + error);
        });

    const writer = transformStream.writable.getWriter();

    return {
        async write(chunk: ArrayBuffer) {
            await writer.write(chunk);
        },
    };
}