# h369a
This program will access an Experia box v10 H369A DSL modem over HTTP and get or change settings from commandline.
I added a program which does the same for an Asus AC68U over SSH (but probably works on all Merlin firmwares).

Introduction
------------
I wrote a Experia box v10 H369AExperia box v10 H369A DSL modem commandline client for easier management.

Currently it supports:
- Forward NAT ports to IP address
- Close NAT ports
- Get external IP address from modem

I wrote this code for my own use so it is not tested except for my own current modem.

Tested on:

 	Hardware Version V1.00
	Software Version V1.01.00T04.0
	Boot Loader Version V1.0.00 

Usage
-----
Usage: ./h369a.pl [-dfhprstuvw] [long options...]

    Example 1: /usr/local/bin/h369a.pl -h 192.168.1.254 -p "secret" -s openvpn
    Example 2: /usr/local/bin/h369a.pl -h 192.168.1.254 -p "secret" -s openvpn --target 192.168.1.6
    Example 3: /usr/local/bin/h369a.pl -h 192.168.1.254 -p "secret" -s openvpn --close
    Example 4: /usr/local/bin/h369a.pl -h 192.168.1.254 -p "secret" --ip
    Example 5: /usr/local/bin/h369a.pl -h 192.168.1.254 -p "secret" --reboot
    Example 6: /usr/local/bin/h369a.pl -h 192.168.1.254 -p "secret" --wifi
    Example 7: /usr/local/bin/h369a.pl -h 192.168.1.254 -p "secret" --devices
    Example 8: /usr/local/bin/h369a.pl -h 192.168.1.254 -p "secret" --status

To open specific ports create services with port mappings manually under Settings > Port Forwarding - IPv4 > Application Configuration > Create New App Name

Options
-------
Run the program without arguments to get a list of options

        --host STR (or -h)      Modem ip
        --username STR (or -u)  Username
        --password STR (or -p)  Password or set your password through
                                environment variable PASSWORD
        --force (or -f)         Force another user to logout
        --ip                    Get WAN IP address
        --reboot (or -r)        Reboot modem
        --service STR (or -s)   Get or change service
        --port INT              Port number to get or set instead of service
                                (TODO: create a service if it does not exist)
        --close                 Delete forwarding
        --target STR (or -t)    Forward service to ip
        --wifi (or -w)          List wifi devices
        --devices (or -d)       List devices
        --status                Get status for interfaces

        --verbose (or -v)       print extra stuff
        --help                  print usage message and exit

Asus AC68U
----------
ac68u.pl has more or less the same options as the h369a.pl for compatibility.

Run the program without arguments to get a list of options

        --host STR (or -h)         Modem ip
        --username STR (or -u)     Username
        --password STR (or -p)     Password or set your password through
                                   environment variable PASSWORD
        --force (or -f)            Not supported on this modem, here for
                                   compatibility with h369a script
        --macmap                   Mapping file location with mac to user
                                   information
        --ip                       Get WAN IP address
        --reboot (or -r)           Reboot modem
        --service STR (or -s)      Get or change service
        --port INT                 LAN port number to get or set instead of
                                   service
        --wanport INT              WAN port number to get or set instead of
                                   service
        --close                    Delete forwarding
        --source STR               Accept connection from ip
        --target STR (or -t)       Forward service to ip
        --wifi (or -w)             List wifi devices
        --devices (or -d)          List devices
        --countrycode STR (or -c)  Set wifi country code. WARNING: Setting an
                                   invalid country code could result in
                                   illegal values
        --status                   Get status for interfaces
        --exec STR                 For development

        --verbose (or -v)          print extra stuff
        --help                     print usage message and exit
 
Known issues
------------
WARNING: If your login failed to many times your access will be disabled for a while.

Credits
-------
- Author: Gerben Versluis
- Distributed under GNU General Public License v3.0
