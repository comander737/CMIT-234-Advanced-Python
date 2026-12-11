# ----------------------------------------------------------------------------
# Name: Andre Bieller
# Assignment 7: Advanced Functions
# Description: Test driver to simulate network traffic
# Date: December 11th, 2026
# ---------------------------------------------------------------------------
import numpy as np
import CMIT235_Package.CMIT235_Tools as cm
from scapy.utils import *
from CMIT235_Package.NetworkCheck import NetworkCheck
from CMIT235_Package.NewNetworkCheck import NewNetworkCheck
from CMIT235_Package.AddedNetworkCheck import AddedNetworkCheck
import sys
import logging
import datetime



logger = logging.getLogger('CMIT235_Network')
logging.basicConfig(filename='NetworkCheck Logs', encoding='utf-8', level=logging.DEBUG)
currentTime = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
logger.info('Program started: ' + currentTime)

# Combine lists
combinedList = cm.mySubList1 + cm.mySubList2 + cm.mySubList3
if not type(combinedList) == list:
    logger.error('combinedList variable is not a list')
    print("combinedList variable is not a list")
    sys.exit()

print("-----------------------The combined list is-------------------------------")
print(combinedList)

# Convert to a numpy array
combinedArray = np.array(combinedList)

# Get the lowest value
minValue = np.min(combinedArray)

# Get the highest value in the array
maxValue = np.max(combinedArray)

print("-----------------------Max/Min is-------------------------------")
print("The highest number is", maxValue)
print("The lowest number is", minValue)

# Get the unique values in the array
uniqueNumbers = np.unique(combinedArray)

print("-----------------------Unique numbers -------------------------------")
print("The unique array is", uniqueNumbers)

for subList in (cm.mySubList1, cm.mySubList2, cm.mySubList3):
    subArray = np.array(subList)

    print("-----------------------Array, Shape, and Dimensions-------------------------------")
    print("The array is", subArray)
    print("Dimension of array", subArray.ndim)
    print("The data shape is", subArray.shape)

    # Slice
    print("-----------------------Slices are-------------------------------")
    print("Last Item", subArray[1, -1])
    print("First Column", subArray[0:, 0])
    print("Second row", subArray[1:])

print("\n-----------------------Begin Week Two-------------------------------")

networkCheck = NetworkCheck()
if not type(networkCheck) is NetworkCheck:
    logger.error('NetworkCheck variable is not a NetworkCheck object')
    print("NetworkCheck variable is not a NetworkCheck object")
    sys.exit()
logger.info("NetworkCheck object created")

# Convert to a numpy array
myNpArray = networkCheck.convertList2NpArray(combinedList)

# Get the lowest value
minValue = networkCheck.getMin(myNpArray)

# Get the highest value in the array
maxValue = networkCheck.getMax(myNpArray)

if minValue < -100:
    raise Exception("minValue is less than -100")
if maxValue > 100:
    raise Exception("maxValue is greater than 100")

print("-----------------------Max/Min is-------------------------------")
print("The highest number is", maxValue)
print("The lowest number is", minValue)

uniqueNumbers = networkCheck.getUniqueValues(myNpArray)

print("-----------------------Unique numbers-------------------------------")
print("The unique array is", uniqueNumbers)

# Parse the three lists for descriptive information
descriptiveInfo = networkCheck.getDescriptiveInfo(cm.mySubList1, cm.mySubList2, cm.mySubList3)
if not type(descriptiveInfo) is dict:
    logger.error('descriptiveInfo variable is not a dict')
    print("descriptiveInfo variable is not a dict")
    sys.exit()

count = 1

# Loop through the dictionary
for _ in range(3):
    strCount = str(count)

    print("-----------------------Lists Descriptions " + strCount + "-------------------------------")
    print("Array dimension", descriptiveInfo["Dimension" + strCount])
    print("Array shape", descriptiveInfo["Shape" + strCount])
    print("Array last item", descriptiveInfo["LastItem" + strCount])
    print("Array Column 0", descriptiveInfo["Column0" + strCount])
    print("Array second row", descriptiveInfo["SecondRow" + strCount])

    count += 1

print("-----------------------Begin Week Three--------------------------------")
print("-----------------------Messages-----------------------")
#Try to print private variable. Print error message when unable
try:
    print(networkCheck.__message1)
except:
    print('Could not retrieve private message "message1"')

print(networkCheck.getMessage1()) #Print messages, using getters when needed.
print(networkCheck.message3)
print(f"{networkCheck.getMessage1():>25}{networkCheck.getMessage2():>25}{networkCheck.message3:>25}") #Print messages using offsets

print("-----------------------Packet Data-----------------------")
try:
    pcapData = rdpcap(cm.pcap) #Read pcap file. Print corresponding data.
except:
    logger.error('pcapData read failed')
    print("pcapData read failed")
    sys.exit()
networkCheck.setSourcePortCount(cm.sport,pcapData)
portCount = networkCheck.getSourcePortCount()
if not type(portCount) is int:
    logger.error('Source port count variable is not an int')
    print("Source port count variable is not an int")
    sys.exit()
print("Number of packets with port ", cm.sport, " found is: ", portCount)
networkCheck.setSourceMacCount(cm.mac_address,pcapData)
macCount = networkCheck.getSourceMacCount()
if not type(macCount) is int:
    logger.error('Source mac count variable is not an int')
    print("Source mac count variable is not an int")
    sys.exit()
print("The number of packets with the mac address ", cm.mac_address, " found is: ", macCount)

print("-----------------------Begin Week Four----------------------")
print("-----------------------Second Descriptive Info----------------------")
newNetworkCheck = NewNetworkCheck() #Create new class object. Get info of sublists using that class.
if not type(newNetworkCheck) is NewNetworkCheck:
    logger.error('NewNetworkCheck object is not a NewNetworkCheck object')
    print("NewNetworkCheck object is not a NewNetworkCheck object")
    sys.exit()
logger.info("NewNetworkCheck object created")
print(newNetworkCheck.getDescriptiveInfo(cm.mySubList1, cm.mySubList2, cm.mySubList3))
print("-----------------------CSV Data Count 1----------------------")
a = networkCheck.pandaRead(cm.csv_data) #Read CSV file. Print features.
print(networkCheck.checkCounts(a, cm.feature3))
print("-----------------------CSV Data Count 2----------------------")
networkCheck.checkCounts(a, cm.feature1, cm.feature2, cm.feature3)

print("-----------------------Begin Week Five----------------------")
combinedNP = newNetworkCheck.convertList2NpArray(combinedList) #Combine the lists. Print their information using an inherited method.
print("Minimum = ", newNetworkCheck.getMin(combinedNP))
print("Maximum = ", newNetworkCheck.getMax(combinedNP))
print("Unique Values = ", newNetworkCheck.getUniqueValues(combinedNP))

print("-----------------------AddedNetworkCheck----------------------")
addedNetworkCheck = AddedNetworkCheck() #Created addedNetworkCheck object. Use it's unique pingCount method, and inherited mac count and check counts methods.
logger.info("AddedNetworkCheck object created")
pingCount = addedNetworkCheck.getPingCount(pcapData)
if not type(pingCount) is int:
    logger.error('Ping count variable is not an int')
    print("Ping count variable is not an int")
    sys.exit()
print("Ping count: ", pingCount)
addedNetworkCheck.setSourceMacCount(cm.mac_address,pcapData)
print("MAC count: ", addedNetworkCheck.getSourceMacCount())
print("Protocol Count: ", addedNetworkCheck.checkCounts(a, cm.feature3))

print("-----------------------Begin Week Seven----------------------")
print("-----------------------Inheritance----------------------")
parentMin = newNetworkCheck.callSuper(cm.mySubList2) #Calls functions using inheritance from parent class.
print("Parent Min: ", parentMin)
subClass = lambda x: issubclass(x, NetworkCheck) #Anonymous function. takes one argument and checks if it is a child of NetworkCheck. Prints if so, logs and exits if not.
try:
    subClass(NewNetworkCheck)
    print("NewNetworkCheck is a subclass of NetworkCheck")
except:
    logger.error('NewNetworkCheck is not a subclass of NetworkCheck')
    print("NewNetworkCheck is not a subclass of NetworkCheck")
    sys.exit()
grandParentMax = addedNetworkCheck.callGrandPareent(cm.mySubList3) #Calls function through inheritance, through grandparent.
print("Parent Max: ", grandParentMax)
try: #Same parent check, using same anonymous function.
    subClass(AddedNetworkCheck)
    print("AddedNetworkCheck is a subclass of NetworkCheck")
except:
    logger.error('AddedNetworkCheck is not a subclass of NetworkCheck')
    print("AddedNetworkCheck is not a subclass of NetworkCheck")
    sys.exit()
print("-----------------------Functions As Variables----------------------")
varNewNetworkCheck = NewNetworkCheck #Sets both classes to variables
varAddedNetworkCheck = AddedNetworkCheck
try:
    issubclass(varNewNetworkCheck, varAddedNetworkCheck) #Checks the parent status of those classes through the variables.
    print("NewNetworkCheck is a subclass of AddedNetworkCheck")
except:
    logger.error('NewNetworkCheck is not a subclass of AddedNetworkCheck')
    print("NewNetworkCheck is not a subclass of AddedNetworkCheck")
    sys.exit()
print("-----------------------Recursive Method----------------------")
def repeat(l): #Takes a list. finds the halfway point, creates two lists from it until there is only one item in a list, then prints that value.
    if len(l) == 1:
        print("List Values: ", l[0])
    else:
        length = len(l) - 1
        half = length // 2 + 1
        if half > 0:
            firstHalf = l[:half]
            secondHalf = l[half:]
            repeat(firstHalf)
            repeat(secondHalf)
        else:
            firstHalf = l[:1]
            secondHalf = l[1:]
            repeat(firstHalf)
            repeat(secondHalf)
repeat(cm.mySubList1[0])