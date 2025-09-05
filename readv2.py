# readv2.py
import sys
import re
from scapy.all import rdpcap, IP, ICMP, Raw

def descifrado_cesar(texto, desplazamiento):
    """
    Descifra un texto cifrado con el algoritmo César.
    """
    resultado = ""
    for caracter in texto:
        if 'a' <= caracter.lower() <= 'z':
            es_mayuscula = caracter.isupper()
            caracter_base = ord('A') if es_mayuscula else ord('a')
            
            caracter_descifrado = chr((ord(caracter) - caracter_base - desplazamiento) % 26 + caracter_base)
            
            resultado += caracter_descifrado
        else:
            resultado += caracter
    return resultado

def contar_palabras_comunes(texto):
    """
    Cuenta la cantidad de palabras comunes en un texto para estimar la probabilidad.
    """
    texto_minusc = texto.lower()
    palabras_comunes = ["el", "la", "los", "las", "un", "una", "unos", "unas", "es", "de", "del", "en", "que", "y", "a", "con", "para", "por", "su", "sus", "como"]
    
    contador = 0
    for palabra in palabras_comunes:
        contador += len(re.findall(r'\b' + palabra + r'\b', texto_minusc))
    
    return contador

def extraer_mensaje_de_pcap(archivo_pcap, ip_origen_deseada):
    """
    Extrae el mensaje carácter a carácter de los paquetes ICMP de un archivo .pcapng.
    """
    try:
        paquetes = rdpcap(archivo_pcap)
    except FileNotFoundError:
        print(f"Error: No se encontró el archivo '{archivo_pcap}'.")
        sys.exit(1)
    
    mensaje = ""
    for paquete in paquetes:

        if paquete.haslayer(ICMP) and paquete.haslayer(Raw) and paquete[IP].src == ip_origen_deseada:
            caracter_binario = paquete[Raw].load
            
            if len(caracter_binario) == 1:
                try:
                    caracter = caracter_binario.decode('utf-8', 'ignore')
                    mensaje += caracter
                except UnicodeDecodeError:
                    continue
            
    return mensaje.strip()

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Uso: python3 readv2.py <archivo_pcapng>")
        sys.exit(1)
    
    if len(sys.argv) == 3:
        ip_filtro = sys.argv[2]
    else:
        ip_filtro = '8.8.8.8' 

    nombre_archivo = sys.argv[1]
    
    texto_cifrado = extraer_mensaje_de_pcap(nombre_archivo, ip_filtro)
    
    if not texto_cifrado:
        print(f"No se pudo extraer un mensaje de los paquetes ICMP del archivo '{nombre_archivo}'.")
        sys.exit(1)

    print("-" * 50)
    print("Iniciando ataque de fuerza bruta para descifrar el mensaje...")
    print("-" * 50)

    posibles_mensajes = []
    
    for desplazamiento in range(26):
        mensaje_descifrado = descifrado_cesar(texto_cifrado, desplazamiento)
        conteo_palabras = contar_palabras_comunes(mensaje_descifrado)
        
        posibles_mensajes.append({
            "desplazamiento": desplazamiento,
            "mensaje": mensaje_descifrado,
            "conteo": conteo_palabras
        })

    mejor_opcion = max(posibles_mensajes, key=lambda x: x["conteo"])
    
    for i, opcion in enumerate(posibles_mensajes):
        mensaje_formato = f"{i:2d}: {opcion['mensaje']}"
        if opcion["desplazamiento"] == mejor_opcion["desplazamiento"]:
            print("\033[92m" + mensaje_formato + "\033[0m")
        else:
            print(mensaje_formato)
            
    print("-" * 50)
    print("Análisis completado. La opción resaltada en verde es la más probable.")

#python3 readv2.py cesar.pcapng