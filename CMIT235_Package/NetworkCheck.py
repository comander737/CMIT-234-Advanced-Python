# ----------------------------------------------------------------------------
# Name: Andre Bieller
# Assignment 7: Advanced Functions
# Description: Test driver to simulate network traffic
# Date: December 11th, 2026
# ---------------------------------------------------------------------------

import io

import numpy as np
from scapy.layers.inet import UDP
from scapy.utils import *
from scapy.layers.l2 import Ether
from multipledispatch import dispatch
import pandas as pd


class NetworkCheck: #Primary class for this program. Contains most of the methods used.

    def __init__(self): #Constructor. Primarily keeps track of the mac address count and port count.
        self.__mac_count = 0
        self.__sport_count = 0
        self.__message1 = "Welcome to message 1"
        self._message2 = "Welcome to message 2"
        self.message3 = "Welcome to message 3"

    def getMessage1(self): #Getter methods for the two private/protected message variables.
        return self.__message1

    def getMessage2(self):
        return self._message2

    def setSourcePortCount(self, port, pcap): #Counts the amount of times a port shows up in a pcap file
        for pkt in pcap:
            if pkt.haslayer(UDP):
                if pkt.sport == port:
                    self.__sport_count += 1

    def getSourcePortCount(self): #Returns the value of sport_count
        return self.__sport_count

    def getSourceMacCount(self): #Returns the value of mac_count
        return self.__mac_count

    def setSourceMacCount(self, mac, pcap): #Counts the amount of times a mac address shows up in a pcap file.
        for pkt in pcap:
            if pkt.haslayer(Ether):
                if pkt.src == mac:
                    self.__mac_count += 1

    def convertList2NpArray(self, myList): #Converts a given list into a numpy array
        return np.array(myList)

    def getMax(self, a): #Gets the max value in a numpy array
        return np.max(a)

    def getMin(self, a): #Gets the minimum value in a numpy array
        return np.min(a)

    def getUniqueValues(self, a): #Gets each value once within a numpy array
        return np.unique(a)

    def getDescriptiveInfo(self, *args): #Retrieves the dimensions, shape, final item, first column, and second row of a numpy array
        descriptiveInfo = {}
        count = 1

        for subList in args: #
            subArray = np.array(subList)
            strCount = str(count)
            descriptiveInfo["Dimension" + strCount] = subArray.ndim
            descriptiveInfo["Shape" + strCount] = subArray.shape
            descriptiveInfo["LastItem" + strCount] = subArray[1, -1]
            descriptiveInfo["Column0" + strCount] = subArray[0:, 0]
            descriptiveInfo["SecondRow" + strCount] = subArray[1:]

            count += 1

        return descriptiveInfo

    def pandaRead(self, csvFile): #Method to read the CSV file in a way that is usable with Pandas
        return pd.read_csv(csvFile)

    @dispatch(object, str) #Return the value count of a given feature using Pandas
    def checkCounts(self, csvData, feature):
        return csvData.value_counts(feature)

    @dispatch(object, str, str, str) #Overloaded method to return the value counts of three features, but organized with a dictionary.
    def checkCounts(self, csvData, feature1, feature2, feature3):
        a = csvData.value_counts(feature1)
        b = csvData.value_counts(feature2)
        c = csvData.value_counts(feature3)
        print(feature1, ": ", a.to_dict())
        print(feature2, ": ", b.to_dict())
        print(feature3, ": ", c.to_dict())