# ----------------------------------------------------------------------------
# Name: Andre Bieller
# Description: Inheritance test. Adds new method to the parent/child chain. 
# Date: December 6th, 2026
# ---------------------------------------------------------------------------
import csv

from scapy.layers.inet import TCP #Import TCP utilities

from CMIT235_Package.NewNetworkCheck import NewNetworkCheck #Import the NewNetworkCheck class, therefore inheriting NetworkCheck as well

class AddedNetworkCheck(NewNetworkCheck): #New network check class.
    def __init__(self):
        super().__init__() #Inherit parent's constructor

    def getPingCount(self, pcap,): #getPingCount function, Takes pcap file as argument. Cycles through th file to count the matching TCP packets
        pingCount = 0
        for pkt in pcap:
           if TCP in pkt and pkt[TCP].window == 4095:
               pingCount += 1
        return pingCount