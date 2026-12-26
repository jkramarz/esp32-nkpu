// Host-test stand-in for ESP-IDF's generated sdkconfig.h. The ESP-IDF port
// headers under components/mbedtls/port/include pull it in for their
// CONFIG_* hardware-acceleration guards (e.g. CONFIG_MBEDTLS_HARDWARE_MPI).
// No CONFIG_* is defined here, so every guard evaluates as 0 and the
// software paths are used -- which is all a host build can do.