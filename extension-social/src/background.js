// Importa la biblioteca CryptoJS para realizar operaciones de cifrado.
import CryptoJS from "crypto-js";

// Variable para almacenar si la extensión está habilitada o deshabilitada.
let isExtensionEnabled = true;

// Sincronizar estado inicial con almacenamiento local.
chrome.storage.local.get(["extensionEnabled"], (result) => {
    isExtensionEnabled = result.extensionEnabled !== false;
    updateContentScriptState();
});

// Función para guardar entradas de registro (logs) en el almacenamiento local.
function saveLogEntry(platform, timestamp, message, aggressionLevel) {
    // Obtiene información almacenada como el deviceId y macAddress.
    chrome.storage.local.get(["deviceId", "macAddress"], (result) => {
        const logEntry = {
            deviceId: result.deviceId || "Unknown", // ID del dispositivo o "Unknown" si no está disponible.
            macAddress: result.macAddress || "Unknown", // Dirección MAC o "Unknown".
            platform, // Plataforma donde se detectó el mensaje.
            timestamp, // Fecha y hora de la detección.
            message, // Mensaje clasificado.
            aggressionLevel // Nivel de agresividad detectado.
        };

        // Obtiene la lista de logs almacenados y añade el nuevo registro.
        chrome.storage.local.get({ logs: [] }, (storageResult) => {
            const logs = storageResult.logs; // Recupera los logs existentes.
            logs.push(logEntry); // Añade el nuevo registro.
            chrome.storage.local.set({ logs }, () => {
                // Callback vacío: el nuevo registro ya se guardó.
            });
        });
    });
}

// Función para actualizar el estado de la extensión en los scripts de contenido.
function updateContentScriptState() {
    // Obtiene todas las pestañas abiertas en el navegador.
    chrome.tabs.query({}, (tabs) => 
        // Envía un mensaje a cada pestaña informando si la extensión está habilitada o no.
        tabs.forEach((tab) => 
            chrome.tabs.sendMessage(tab.id, { type: 'updateState', enabled: isExtensionEnabled }, () => {
                if (chrome.runtime.lastError) {
                    return;
                }
            })
        )
    );
}

// Función para truncar texto largo a un tamaño máximo.
const truncateText = (text, maxLength = 20) => 
    text.length > maxLength ? text.substring(0, maxLength) + "..." : text;

// Función para clasificar texto enviándolo al servidor Flask.
async function classifyText(text, platform) {
    try {
        // Obtiene la clave de cifrado desde el almacenamiento local.
        const encryptionKeyHex = await new Promise((resolve) => {
            chrome.storage.local.get(["encryptionKey"], (result) => {
                resolve(result.encryptionKey);
            });
        });

        // Convierte la clave de cifrado a un formato hexadecimal.
        const encryptionKey = CryptoJS.enc.Hex.parse(encryptionKeyHex);
        const iv = CryptoJS.lib.WordArray.random(16); // Genera un IV aleatorio.

        // Cifra el texto utilizando AES.
        const encrypted = CryptoJS.AES.encrypt(text, encryptionKey, { iv: iv });
        const encryptedText = encrypted.ciphertext.toString(CryptoJS.enc.Hex); // Texto cifrado.
        const ivHex = iv.toString(CryptoJS.enc.Hex); // IV en formato hexadecimal.

        // Obtiene el deviceId desde el almacenamiento local.
        const deviceId = await new Promise((resolve) => {
            chrome.storage.local.get(["deviceId"], (result) => {
                resolve(result.deviceId || "Unknown");
            });
        });

        // Envía el texto cifrado al servidor Flask para clasificarlo.
        const response = await fetch('http://localhost:5000/classify', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text: encryptedText, platform, deviceId, iv: ivHex })
        });

        // Maneja errores en la respuesta HTTP.
        if (!response.ok) {
            const errorText = await response.text();
            throw new Error(`HTTP error! status: ${response.status}, cuerpo: ${errorText}`);
        }

        const result = await response.json(); // Convierte la respuesta a JSON.

        // Verifica si la respuesta contiene el nivel de agresividad y su probabilidad.
        if (result?.level && result.probability !== undefined) {
            return result; // Devuelve los resultados al llamador.
        }

        throw new Error("The server response does not contain the expected data.");
    } catch (error) {
        console.error("Error when sorting text:", error);
        return null; 
    }
}

// Función para desbloquear el acceso a internet.
async function unblockInternet(deviceId, reason = "Desbloqueo manual", targetUrl = "https://aulasvirtuales.epn.edu.ec") {
    const response = await fetch('http://localhost:5000/unblock-internet', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId, reason, url: targetUrl })
    });

    if (!response.ok) {
        const errorText = await response.text();
        throw new Error(`HTTP error! status: ${response.status}, cuerpo: ${errorText}`);
    }

    return response.json();
}

// Función para obtener la dirección MAC desde el servidor Flask.
async function getMacAddress() {
    try {
        const response = await fetch('http://localhost:5000/get-mac'); // Solicita la dirección MAC.
        if (!response.ok) throw new Error(`Error in the application: ${response.statusText}`);

        const data = await response.json();
        if (data.mac) {
            console.log("MAC address obtained:", data.mac);
            chrome.storage.local.set({ macAddress: data.mac }); // Guarda la MAC en el almacenamiento local.
        } else {
            console.error("Could not obtain MAC address");
        }
    } catch (error) {
        console.error("Error obtaining MAC address:", error);
    }
}

// Genera un ID único para identificar al dispositivo.
const generateUniqueId = () => 
    'xxxx-xxxx-4xxx-yxxx-xxxxxx'.replace(/[xy]/g, (c) => {
        const r = Math.random() * 16 | 0;
        const v = c === 'x' ? r : (r & 0x3 | 0x8);
        return v.toString(16);
    });

// Función para identificar la plataforma según la URL del navegador.
const getPlatform = (url) => {
    const platforms = {
        'epn.edu.ec': 'EPN',
        'moodle': 'Moodle',
        'teams.microsoft.com': 'Microsoft Teams',
        'meet.google.com': 'Google Meet',
        'classroom.google.com': 'Google Classroom',
        'zoom.us': 'Zoom',
    };

    // Busca la plataforma en el objeto platforms comparando la URL.
    return Object.entries(platforms).find(([key]) => url.includes(key))?.[1] || 'Desconocida';
};

// Variable para contar los mensajes sexistas detectados.
let sexismCount = 0;

// Función para bloquear el acceso a internet.
function blockInternet(reason = "Contenido violento detectado", countdownSeconds = 5, targetUrl = null) {
    chrome.storage.local.get(["deviceId"], (result) => {
        const deviceId = result.deviceId || "Unknown";

        // Mostrar alerta en la pestaña activa antes de bloquear.
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            const activeTab = tabs?.[0];
            if (!activeTab?.id) return;
            
            // Guardar el ID de la pestaña para cerrarla después
            const tabIdToClose = activeTab.id;
            
            // Si no se proporcionó URL, usar la de la pestaña activa
            const urlToBlock = targetUrl || activeTab.url || "https://aulasvirtuales.epn.edu.ec";
            
            chrome.tabs.sendMessage(
                activeTab.id,
                {
                    type: 'showBlockAlert',
                    reason,
                    seconds: countdownSeconds
                },
                () => {
                    if (chrome.runtime.lastError) {
                        return;
                    }
                }
            );

            // Invocar el bloqueo inmediatamente (el servidor ejecutará el script con su propio contador)
            fetch('http://localhost:5000/block-internet', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ deviceId, reason, url: urlToBlock })
            })
            .then(response => response.json())
            .then(data => {
                console.log("Internet blocking:", data.status);
                console.log("Blocked URL:", urlToBlock);
                chrome.storage.local.set({ internetBlocked: true });
            })
            .catch(error => {
                console.error("Error blocking internet:", error);
            });

            // Espera a que termine el conteo antes de cerrar la pestaña
            setTimeout(() => {
                // Cerrar la pestaña usando el ID guardado
                chrome.tabs.remove(tabIdToClose, () => {
                    if (chrome.runtime.lastError) {
                        console.error("Error al cerrar pestaña:", chrome.runtime.lastError.message);
                    } else {
                        console.log("Pestaña cerrada exitosamente:", tabIdToClose);
                    }
                });

                // Notificar al usuario
                chrome.notifications.create({
                    type: 'basic',
                    iconUrl: '../icons/icon2_Violence.png',
                    title: 'Acceso Bloqueado',
                    message: `Sitio bloqueado y pestaña cerrada. Razón: ${reason}`
                });
            }, countdownSeconds * 1000);
        });
    });
}

// Escucha mensajes enviados desde los scripts de contenido o el popup.js.
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    // Si no hay deviceId o macAddress, los genera o solicita.
    chrome.storage.local.get(["deviceId", "macAddress"], (result) => {
        if (!result.deviceId) {
            const deviceId = generateUniqueId();
            chrome.storage.local.set({ deviceId });
        }

        if (!result.macAddress) {
            getMacAddress();
        }
    });

    // Si el mensaje es para activar/desactivar la extensión.
    if (message.type === "toggleExtension") {
        isExtensionEnabled = message.enabled; // Actualiza el estado de la extensión.
        chrome.storage.local.set({ extensionEnabled: isExtensionEnabled });
        console.log(`The extension is ${isExtensionEnabled ? "ON" : "OFF"}`);
        updateContentScriptState(); // Notifica a los content scripts.
    } else if (message.type === "unblockInternet") {
        const password = message.password || "";
        if (password !== "P@ssw0rd") {
            sendResponse({ success: false, error: "Contraseña incorrecta." });
            return true;
        }

        chrome.storage.local.get(["deviceId"], (result) => {
            const deviceId = result.deviceId || "Unknown";
            const targetUrl = message.url || "https://aulasvirtuales.epn.edu.ec";
            
            unblockInternet(deviceId, "Desbloqueo autorizado desde extensión", targetUrl)
                .then(() => {
                    chrome.storage.local.set({ internetBlocked: false });
                    sendResponse({ success: true });
                })
                .catch((error) => {
                    console.error("Error unblocking internet:", error);
                    sendResponse({ success: false, error: "No se pudo desbloquear." });
                });
        });
        return true;
    } else if (message.type === "classifyText" && isExtensionEnabled) {
        const platform = getPlatform(sender.tab?.url || ''); // Detecta la plataforma.
        classifyText(message.text, platform).then((response) => {
            if (response) {
                sendResponse(response); // Envía la respuesta al remitente.

                const timestamp = new Date().toLocaleString(); // Fecha y hora actual.
                saveLogEntry(platform, timestamp, message.text, response.level); // Guarda el log.

                // Bloquea internet según las reglas definidas.
                if (response.level === "Violence") {
                    blockInternet("Contenido violento detectado en el mensaje");
                } else if (response.level === "Sexism") {
                    sexismCount++;
                    if (sexismCount >= 5) {
                        blockInternet(`Detectados ${sexismCount} mensajes sexistas`);
                        sexismCount = 0; // Reiniciar contador después de bloquear
                    }
                }

                // Genera una notificación para el usuario.
                const level = response.level;
                const icon = level === "Violence"
                    ? '../icons/icon2_Violence.png'
                    : '../icons/icon3_Advertence.png';

                let notificationMessage = `Mensaje: "${truncateText(message.text, 20)}".`;
                if (level === "No Offensive") {
                    notificationMessage = `No se detectó contenido abusivo en: "${truncateText(message.text, 20)}".`;
                } else if (level === "Humor and Offensive Comments") {
                    notificationMessage = `Se detectó humor ofensivo en: "${truncateText(message.text, 20)}".`;
                } else if (level === "Sexism") {
                    notificationMessage = `Se detectó lenguaje sexista en: "${truncateText(message.text, 20)}".`;
                } else if (level === "Violence") {
                    notificationMessage = `Se detectó contenido violento en: "${truncateText(message.text, 20)}".`;
                }

                chrome.notifications.create({
                    type: 'basic',
                    iconUrl: icon,
                    title: 'Entorno Digital Seguro',
                    message: notificationMessage
                });
            } else {
                sendResponse({ error: "Text could not be classified" });
            }
        }).catch((error) => {
            console.error("Error in classifyText:", error);
            sendResponse({ error: "An error occurred while trying to classify the text" });
        });
        return true; 
    }
});

// Cuando la extensión se instala, configura valores iniciales.
chrome.runtime.onInstalled.addListener(() => {
    const deviceId = generateUniqueId();
    chrome.storage.local.set({ deviceId });

    const encryptionKey = generateEncryptionKey();
    chrome.storage.local.set({ encryptionKey });

    sendEncryptionKeyToServer(deviceId, encryptionKey);

    getMacAddress();
});

// Genera una clave de cifrado aleatoria.
function generateEncryptionKey() {
    const key = CryptoJS.lib.WordArray.random(32); // Clave de 256 bits.
    return key.toString(CryptoJS.enc.Hex);
}

// Envía la clave de cifrado al servidor para registro.
function sendEncryptionKeyToServer(deviceId, encryptionKey) {
    fetch('http://localhost:5000/register-device', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId, encryptionKey })
    })
    .then(response => {
        if (!response.ok) {
            throw new Error(`Error in the application: ${response.status}`);
        }
        return response.json();
    })
    .then(data => {
        console.log('Encryption key successfully sent to the server:', data);
    })
    .catch(error => {
        console.error('Error sending encryption key to server:', error);
    });
}
