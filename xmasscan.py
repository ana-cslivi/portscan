from scapy.all import IP, TCP, sr, ICMP, RandShort
 
lote = 200
 
def envia_pacotes(alvo, inicial, final):
    respondidos = []
    for i in range(inicial, final + 1, lote):
        fim = min(i + lote - 1, final)  # no ultimo lote, nao passa do final pedido
        pacotes = IP(dst=alvo) / TCP(sport=RandShort(), dport=(i, fim), flags="FPU")
        res, sem_resposta = sr(pacotes, timeout=2, retry=1, verbose=0)
        respondidos.extend(res)
    return respondidos
 
def analise_pacotesXMAS(alvo, inicial, final):
    result = [1] * (final - inicial + 1)  # comecam como aberta/filtrada (sem resposta)
    respondidos = envia_pacotes(alvo, inicial, final)
    for enviado, recebido in respondidos:
        posicao = enviado[TCP].dport - inicial  # posicao da porta na lista
        if recebido.haslayer(ICMP):
            icmp = recebido[ICMP]
            if icmp.type == 3 and icmp.code in (1, 2, 3, 9, 10, 13):
                result[posicao] = 2  # filtrada
        elif recebido.haslayer(TCP):
            if int(recebido[TCP].flags) in (0x04, 0x14):  # bit RST ligado
                result[posicao] = 0  # fechada
    return result
 