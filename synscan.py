from scapy.all import IP, TCP, sr, ICMP, RandShort

lote = 200

def envia_pacotes(alvo, inicial, final):
    respondidos = []
    for i in range(inicial, final + 1, lote):
        fim = min(i + lote - 1, final)  # no ultimo lote, nao passa do final pedido
        pacotes = IP(dst=alvo) / TCP(sport=RandShort(), dport=(i, fim), flags="S")  # monta pacotes em lote
        res, sem_resposta = sr(pacotes, timeout=2, retry=1, verbose=0)
        respondidos.extend(res)  # acumula os lotes sem sobrescrever
    return respondidos

def analise_pacotesSYN(alvo, inicial, final):
    result = [2] * (final - inicial + 1)  # comecam como filtradas
    respondidos = envia_pacotes(alvo, inicial, final)
    for enviado, recebido in respondidos:
        posicao = enviado[TCP].dport - inicial  # posicao da porta na lista
        if recebido.haslayer(ICMP):
            continue  # ICMP de erro: continua filtrada
        elif recebido.haslayer(TCP):
            flags = int(recebido[TCP].flags)
            if (flags & 0x12) == 0x12:   # SYN e ACK ligados: aberta
                result[posicao] = 1
            elif flags & 0x04:           # RST ligado: fechada
                result[posicao] = 0
            else:
                result[posicao] = 3      # resposta TCP inesperada (nao adiciona item novo na lista)
    return result