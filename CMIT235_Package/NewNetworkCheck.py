# ----------------------------------------------------------------------------
# Name: Andre Bieller
# Assignment 7: Advanced Functions
# Description: Test driver to simulate network traffic
# Date: December 11th, 2026
# ---------------------------------------------------------------------------

from CMIT235_Package.NetworkCheck import NetworkCheck
import numpy as np

class NewNetworkCheck (NetworkCheck): #Child class of NetworkCheck's class.
    def __init__(self):
        super().__init__()

    def getDescriptiveInfo(self, *args): #Overrode method from the parent class, giving a different set of information.
        descriptiveInfo = {}
        count = 1

        for subList in args:  #
            subArray = np.array(subList)
            strCount = str(count)
            descriptiveInfo["Dimension" + strCount] = subArray.ndim
            descriptiveInfo["Shape" + strCount] = subArray.shape
            descriptiveInfo["Mean" + strCount] = subArray.mean()
            descriptiveInfo["Median" + strCount] = np.median(subArray)
            descriptiveInfo["StandardDeviation" + strCount] = np.std(subArray)

            count += 1

        return descriptiveInfo

    def callSuper(self, array: list): #Calls parent's getMin function, using a given list.
        result = super().getMin(array)
        print("Parent Min: ", result)