from scapy.all import IP, UDP, sr, ICMP, RandShort

lote = 200

def envia_pacotes(alvo, inicial, final):
    respondidos = []
    for i in range(inicial, final + 1, lote):
        fim = min(i + lote - 1, final)  
        pacotes = IP(dst=alvo) / UDP(sport=RandShort(), dport=(i, fim)) #sport no udp: aleatoria pro scapy nao confundir com dns, que é a porta padrao
        res, sem_resposta = sr(pacotes, timeout=2, retry=2, verbose=0)
        respondidos.extend(res)
    return respondidos

def analise_pacotesUDP(alvo, inicial, final):
    result = [3] * (final - inicial + 1)  # comecam como aberta/filtrada
    respondidos = envia_pacotes(alvo, inicial, final)
    for enviado, recebido in respondidos:
        posicao = enviado[UDP].dport - inicial  
        if recebido.haslayer(ICMP):
            icmp = recebido[ICMP]
            if icmp.type == 3 and icmp.code == 3 and recebido.src == enviado.dst:
                result[posicao] = 0  # port unreachable vindo do proprio alvo: fechada
            elif icmp.type == 3 and icmp.code in (0, 1, 2, 9, 10, 13):
                result[posicao] = 2  # bloqueada por firewall/roteador: filtrada
        elif recebido.haslayer(UDP):
            result[posicao] = 1  # resposta UDP: aberta
    return result