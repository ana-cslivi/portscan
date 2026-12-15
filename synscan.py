from scapy.all import IP, TCP, sr, ICMP, RandShort

lote = 200

def envia_pacotes(alvo, inicial, final):
    respondidos = []
    for i in range(inicial, final + 1, lote):
        fim = min(i + lote - 1, final)  
        pacotes = IP(dst=alvo) / TCP(sport=RandShort(), dport=(i, fim), flags="S") 
        res, sem_resposta = sr(pacotes, timeout=2, retry=1, verbose=0)
        respondidos.extend(res)  # acumula os lotes sem sobrescrever
    return respondidos

def analise_pacotesSYN(alvo, inicial, final):
    result = [2] * (final - inicial + 1)  # comecam como filtradas
    respondidos = envia_pacotes(alvo, inicial, final)
    for enviado, recebido in respondidos:
        posicao = enviado.getlayer(TCP).dport - inicial 
        if recebido.haslayer(ICMP):
            continue  # ICMP: continua filtrada
        elif recebido.haslayer(TCP):
            flags = str(recebido.getlayer(TCP).flags)
            if "S" in flags and "A" in flags:   # SYN e ACK ligados: aberta
                result[posicao] = 1
            elif "R" in flags:           # RST ligado: fechada
                result[posicao] = 0
            else:
                result[posicao] = 3      # resposta TCP inesperada
    return result