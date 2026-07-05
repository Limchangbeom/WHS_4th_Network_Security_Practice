#include <stdlib.h>
#include <stdio.h>
#include <pcap.h>
#include <arpa/inet.h>
#include "myheader.h" // 제공된 헤더파일 포함

void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
    // 1. Ethernet Header 파싱 및 출력
    struct ethheader *eth = (struct ethheader *)packet;

    // IPv4 패킷(0x0800)인 경우만 진행
    if (ntohs(eth->ether_type) == 0x0800) { 
        
        // 2. IP Header 파싱
        struct ipheader *ip = (struct ipheader *)(packet + sizeof(struct ethheader)); 
        
        // TCP 프로토콜(IPPROTO_TCP)인 경우만 처리 (UDP 및 기타 무시)
        if (ip->iph_protocol == IPPROTO_TCP) {
            
            printf("\n==================== PACKET CAPTURED ====================\n");

            // Ethernet 정보 출력
            printf("[Ethernet Header]\n");
            printf("   Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
                   eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
            printf("   Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
                   eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
                   eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);

            // IP 정보 출력
            printf("[IP Header]\n");
            printf("   Src IP : %s\n", inet_ntoa(ip->iph_sourceip));   
            printf("   Dst IP : %s\n", inet_ntoa(ip->iph_destip));    

            // IP 헤더 길이 계산 (4비트 필드 값 * 4바이트)
            int ip_header_len = ip->iph_ihl * 4;

            // 3. TCP Header 파싱
            struct tcpheader *tcp = (struct tcpheader *)((u_char *)ip + ip_header_len);
            
            printf("[TCP Header]\n");
            printf("   Src Port: %d\n", ntohs(tcp->tcp_sport));
            printf("   Dst Port: %d\n", ntohs(tcp->tcp_dport));

            // TCP 헤더 길이 계산 (오프셋 값 * 4바이트)
            int tcp_header_len = TH_OFF(tcp) * 4;

            // 4. HTTP Message (Payload) 위치 및 크기 계산
            u_char *payload = (u_char *)tcp + tcp_header_len;
            
            // 전체 IP 패킷 길이에서 (IP 헤더 길이 + TCP 헤더 길이)를 빼서 데이터 크기 계산
            int total_ip_len = ntohs(ip->iph_len);
            int payload_len = total_ip_len - (ip_header_len + tcp_header_len);

            printf("[HTTP Message / Payload] (Size: %d bytes)\n", payload_len);
            if (payload_len > 0) {
                // 패킷 데이터 출력 (바이너리 오염 방지를 위해 가독성 있는 문자만 출력하거나 제한적 출력)
                for (int i = 0; i < payload_len; i++) {
                    // 출력 가능한 문자이거나 줄바꿈/탭 문자인 경우 출력
                    if ((payload[i] >= 32 && payload[i] <= 126) || payload[i] == '\n' || payload[i] == '\r' || payload[i] == '\t') {
                        putchar(payload[i]);
                    } else {
                        putchar('.'); // 출력 불가능한 제어문자는 점(.)으로 표시
                    }
                }
                printf("\n");
            } else {
                printf("   (No Payload / Control Packet)\n");
            }
            printf("=========================================================\n");
        }
    }
}

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    
    // 요구사항: TCP protocol만을 대상으로 하므로 필터를 "tcp"로 변경
    char filter_exp[] = "tcp";
    bpf_u_int32 net = 0;

    // Step 1: enp0s3(내 컴퓨터 기준 ens33) 인터페이스에서 실시간 캡처 세션 열기
    handle = pcap_open_live("enp0s3", BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Could not open device enp0s3: %s\n", errbuf);
        return 2;
    }

    // Step 2: BPF 필터 컴파일 및 설정
    if (pcap_compile(handle, &fp, filter_exp, 0, net) < 0) {
        fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return 2;
    }
    if (pcap_setfilter(handle, &fp) < 0) {
        pcap_perror(handle, "Error:");
        exit(EXIT_FAILURE);
    }

    // Step 3: 패킷 캡처 루프 가동
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);   
    return 0;
}
