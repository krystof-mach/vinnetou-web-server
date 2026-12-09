když spustím vinnetou univerzální binárku na linuxu po tom, co použiju chmod z té webovky, tak vinnetou nejde spustit. 1. chybí ti tam příkaz na první spuštění, když vinnetou.toml ještě neexistuje

2\. když vinnetou spustím, tak se document root, ani serveroot nevytvoří, protože access denied. když vytvořím vinnetou.toml, tak to je pouze default nakonfigurované a toml zůstává pázdný.

a defaultně je tam že document root je v ./public, což 1. není pravda, protože tam není a 2. documentroot má být dle standardů v /srw/www/vinnetou a serveroot v /etc/vinnetou, takže nechápu, co jsi udělal.

3.píše to, že php interpretr neexistuje a že je potřeba ho doinstalovat, takže buď to tam má být out of the box, nebo kdyby to binárku moc zvětšilo, tak má ten plugin alespoň existovat

