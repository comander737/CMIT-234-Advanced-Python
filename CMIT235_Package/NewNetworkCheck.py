# ----------------------------------------------------------------------------
# Name: Andre Bieller
# Description: NewNetworkCheckClass to demonstrate overriding principals.
# Date: December 6th, 2026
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