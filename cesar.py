import sys 

def cifradoCesar(texto, des):
    resultado = ""
    for caracter in texto:
        if 'a' <= caracter.lower() <= 'z':
            esMayus = caracter.isupper()
            caracterBase = ord('A') if esMayus else ord('a')

            caracterCifrado = chr((ord(caracter) - caracterBase + des) % 26 + caracterBase)
            resultado += caracterCifrado

        else: 
            resultado += caracter
    return resultado

if __name__ == "__main__":

    if len(sys.argv) != 3:
        sys.exit(1)
    
    txt = sys.argv[1]

    try:
        valor = int (sys.argv[2])
    except ValueError:
        print ("fail")
        sys.exit(1)

    encriptar = cifradoCesar(txt, valor)
    print(f"Texto original: {txt}")
    print(f"Texto encriptado: {encriptar}")

    # python3 cesar.py "criptografia y seguridad en redes" 9