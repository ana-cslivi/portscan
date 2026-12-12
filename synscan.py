from scapy.all import IP, TCP, sr, ICMP
estados = {}

lote = 200

def envia_pacotes(alvo, inicial,final):
    respondidos = []
    for i in range(inicial,final+1,lote):
        fim = min(i+lote-1,final) #utilizado quando o valor final com lote for maior que o final determinado pelo usuario
        pacotes = IP(dst=alvo)/TCP(dport=(i,fim),flags = 'S') #monta pacotes em lote
        res, sem_resposta = sr(pacotes, timeout=2, retry=1, verbose=0);
        respondidos.extend(res) #acumula os lotes sem sobrescrever
    return respondidos

def analise_pacotesSYN(alvo, inicial, final):
    result = [2] * (final - inicial + 1) #comecam como filtradas
    respondidos = []
    respondidos = envia_pacotes(alvo,inicial,final)
    for enviados, recebidos in respondidos: #for pras portas recebidas, enviados existe pois é uma tupla e queremos determinar que usemos apenas os recebidos
        porta = enviados[TCP].dport - inicial #posicao da porta na lista
        if (recebidos.haslayer(ICMP)): continue;
        elif (recebidos.haslayer(TCP)):
            resultado = recebidos.getlayer(TCP).flags
            if (resultado == 0x12): #se ta aberta
                result[porta] = 1
            elif (resultado == 0x14 or resultado == 0x04): #se ta fechada
                result[porta] = 0
            else: result.append(3)

    return result
    
