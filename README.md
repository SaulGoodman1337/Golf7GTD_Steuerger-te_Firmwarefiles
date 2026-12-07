# Golf 7 GTD – Steuergeräte-Firmware (OEM-Flashdateien, entschlüsselt)

Fahrzeug: VW Golf 7 GTD (AU-VW37 / 5Q0, MQB, Modelljahr 2016), 2.0 TDI CUNA, DSG DQ250.
Quelle der Steuergeräteliste: VCDS-Autoscan vom 23.11.2026 (VCDS DRV 26.3.0.0, Datenstand DS375.1),
das neueste vorhandene Autoscan-Protokoll. Fahrgestellnummer, Kennzeichen, Seriennummern und VCID
sind hier bewusst weggelassen, weil das Repository öffentlich ist.

Dieses Repository gehört zum Projekt [DelphiMIB2_AppConnectPlus](https://github.com/SaulGoodman1337/DelphiMIB2_AppConnectPlus)
(dort als Submodul eingebunden). Reverse Engineering zum Radio liegt in
[DelphiMIB2_ReverseEngineering](https://github.com/SaulGoodman1337/DelphiMIB2_ReverseEngineering).

> Nur zur Offline-Analyse. Keine Flashfreigabe: Ob eine Datei wirklich in ein bestimmtes Gerät
> geflasht werden darf, entscheidet die Kennungsprüfung im ODX (siehe `info.json`, Abschnitt `sessions`).

## Aufbau

| Ordner | Inhalt |
|---|---|
| `original/<Adresse>_<Gerät>/` | Unveränderte OEM-Dateien (`FL_*.frf`). Gleichnamige Dateien mit unterschiedlichem SHA-256 sind absichtlich alle erhalten (Suffix `(1)`, `(2)`). |
| `entschluesselt/<Adresse>_<Gerät>/<Datei>/` | Ergebnis je eindeutigem ODX-Inhalt: entschlüsselte ODX-Datei, die Flash-Blöcke `FD_*.bin` und `info.json` (Kennungen, Blockadressen, Methode, SHA-256). |
| `datensaetze/` | Parametrier-Datensätze (VAS `GetParametrizeData`-XML) für im Auto verbaute Teilenummern. |
| `werkzeuge/frf_extract.py` | Das hier verwendete Entpack-Skript. |
| `werkzeuge/schluessel_test.py`, `werkzeuge/oeffentliche_aes_schluessel.txt` | Test aller öffentlich bekannten AES-Schlüssel gegen die verschlüsselten Blöcke. |
| `SHA256SUMS` | Prüfsummen aller Dateien (`sha256sum -c SHA256SUMS`). |

## Verbaute Steuergeräte (VCDS-Autoscan 23.11.2026)

| Adr. | Steuergerät | Teilenummer SW | HW | Bauteil / SW-Stand | Firmware hier |
|---|---|---|---|---|---|
| 01 | Motorelektronik J623 (CUNA) | 04L 906 026 BS | 04L 907 309 R | R4 2.0l TDI H22 **7611** | ja, exakt (7611) |
| 02 | Getriebe J743 (DQ250-6F) | 0D9 300 042 N | 02E 927 770 AQ | H53 **5221** | ja, exakt (5221) + älterer Stand 5006 |
| 03 | Bremsenelektronik J104 (ESC MK100) | 3Q0 907 379 AA | 3Q0 907 379 F | H42 **0623** | ja, exakt (0623) |
| 08 | Klima/Heizung J255 (Climatronic) | 5G0 907 044 BD | 5G0 907 044 BD | H03 1001 | nein, nicht vorhanden |
| 09 | Zentralelektrik J519 (BCM MQBAB H) | 5Q0 937 084 AS | 5Q0 937 084 AN | H24 **0175** | ja, exakt (0175) |
| 09-1 | Wischermotor | 5G1 955 119 A | 5G1 955 119 A | 0551 | nein |
| 09-2 | Regen-/Lichtsensor | 5Q0 955 547 A | 5Q0 955 547 A | 0059 | nein |
| 09-3 | Schiebedach J245 | 8V3 959 591 A | 8V3 959 591 A | H03 0004 | nein |
| 10 | Einparkhilfe J446 (8 Kanal) | 5Q0 919 294 K | 5Q0 919 294 A | H03 **0054** | ja, exakt (0054) |
| 15 | Airbag J234 | 5Q0 959 655 AA | 5Q0 959 655 AA | 015 0388 | nein |
| 15-1/2 | Gurtstraffer links/rechts | 5G0 980 945 B / 946 B | – | H36 0350 | nein |
| 16 | Lenkradelektronik J524 | 5Q0 953 521 P | 5Q0 953 569 A | 075 0195 | nein |
| 17 | Kombiinstrument J285 (analog, MFA) | 5G1 920 757 A | 5G1 920 757 A | 302 **6420** | ja, Nachfolgestand **6430** (akzeptiert laut ODX den Ausgangsstand 6420) |
| 19 | Gateway J533 (GW MQB High, Lear) | 5Q0 907 530 AJ | 5Q0 907 530 F | HW-Version 128, **1244** | ja, exakt (1244; HW-Version 128 steht in der ODX-Freigabeliste) |
| 19-2 | Multifunktionslenkrad | 5G0 959 442 M | 5G0 959 442 M | H11 0103 | nein |
| 19-3 | Batterieüberwachung J367 | 5Q0 915 181 G | 5Q0 915 181 G | H04 8050 | nein |
| 20 | Fernlichtassistent J844 | 5G0 857 511 D | 5G0 857 511 D | H05 0002 | nein |
| 42 | Türelektronik Fahrer J386 | 5Q0 959 593 E | 5Q0 959 593 B | 020 **0041** | ja, exakt (0041) + neuerer Stand 0042 |
| 42-1 | Tür hinten links | 5Q0 959 811 | 5Q0 959 811 | 005 0005 | nein |
| 44 | Lenkhilfe J500 (EPS MQB ZFLS) | 3Q0 909 144 J | 3Q0 909 144 H | 505 **5063** | ja, 5063 (Dateien JH1, JH2, JH7, siehe unten) |
| 47 | Soundsystem J525 (MIB2 lite amp) | 5Q0 035 456 | 5Q0 035 456 | H20 0130 | nein (nur Parametrier-Datensatz) |
| 52 | Türelektronik Beifahrer J387 | 5Q0 959 592 E | 5Q0 959 592 B | 020 **0041** | ja, exakt (0041) + neuerer Stand 0042 |
| 52-1 | Tür hinten rechts | 5Q0 959 812 | 5Q0 959 812 | 005 0005 | nein |
| 55 | Leuchtweitenregulierung J431 | 5Q0 907 357 | 6R0 907 357 A | 005 **0080** | ja, exakt (0080) |
| 5F | Informationselektronik J794 (Discover Media, Delphi MU-S-N-ER) | 3Q0 035 864 A | 3Q0 035 864 A | 820 0624 (Stand zum Scan) | nicht hier: Radio-Firmware liegt im RE-Repo (`firmware/mib2`) |
| 5F-1 | Display | 3G0 919 605 D | 3G0 919 605 D | H43 4063 | nein |
| A9 | Körperschallaktuator J869 | 5G0 907 159 | 4H0 907 159 A | H06 0014 | nein |
| C0 | Aktuator Außengeräusch J943 | 5G0 907 160 | 4G0 907 160 B | H09 0006 | nein |

Nicht verbaut laut Scan: A5 (Frontkamera), 13 (Front Assist).

## Entschlüsselung – was ging und was nicht

Verfahren (alle offen dokumentiert):

1. **FRF-Container**: FRF-Dateien sind ZIP-Archive, die mit einem „rekursiven XOR“ verschlüsselt sind.
   Schlüssel und Algorithmus aus [bri3d/VW_Flash](https://github.com/bri3d/VW_Flash) (`frf/decryptfrf.py`, `data/frf.key`).
   Ergebnis: die ODX-Datei (ASAM MCD-2D/ODX-F, XML). Das gelang bei **allen** Dateien.
2. **ODX-Flashblöcke**: Jeder `FLASHDATA`-Block trägt `ENCRYPT-COMPRESS-METHOD` aus zwei Hex-Ziffern:
   erste Ziffer Kompression (`0` keine, `A` LZSS), zweite Ziffer Verschlüsselung (`0` keine, sonst herstellerspezifisch).
   Klartextblöcke und LZSS werden mit dem Verfahren aus VW_Flash (`extractodx.py`, `decompress_raw_lzss10`) ausgegeben.
3. **DQ250-MQB-Getriebe**: Methode `11` ist hier das DSG-Verfahren aus VW_Flash (`lib/crypto/dsg.py`, Schlüssel `data/mqb_dsg_key.bin`) plus LZSS.
   Prüfung: Im entschlüsselten CAL-Block `FD_4.bin` steht ab 0x1FFC0 der Boxcode `0D9300042N_5221_OTTL`.

Ausgeführt mit `werkzeuge/frf_extract.py` (setzt einen Klon von VW_Flash und `pycryptodome` voraus):

    git clone https://github.com/bri3d/VW_Flash
    pip install pycryptodome
    python3 werkzeuge/frf_extract.py VW_Flash original/<Ordner>/<Datei>.frf <Ausgabeordner>

| Steuergerät | Datei | Blöcke Klartext | Ergebnis |
|---|---|---|---|
| 01 Motor | FL_04L906026BS_7611__V001 | 0 von 5 | ODX entschlüsselt; alle 5 Blöcke Methode `AA` (LZSS + Bosch-Verschlüsselung). Entropie 8,0 Bit/Byte, also echte Blockchiffre, kein XOR. Kein öffentliches Verfahren bekannt; Blöcke als `*_roh_verschluesselt.bin` abgelegt. |
| 02 DSG | FL_0D9300042N_5221 / 5006 | 3 von 3 | vollständig entschlüsselt und entpackt (DRIVER 2 062 B, ASW 1 245 184 B, CAL 131 072 B) |
| 03 ESC | FL_3Q0907379AA_0623 | 2 von 2 | Klartext (Methode `00`) |
| 09 BCM | FL_5Q0937084AS_0175_S | 2 von 2 | Klartext |
| 10 Einparkhilfe | FL_5Q0919294K__0054 | 5 von 5 | Klartext |
| 17 Kombi | FL_5G1920757A__6430_S | 2 von 16 | ODX entschlüsselt; nur die zwei 16-Byte-DRIVER-Blöcke sind Klartext. Datenblöcke Methode `11`, Treiber Methode `01` (Continental-Verschlüsselung, Entropie 8,0). Kein öffentliches Verfahren bekannt; roh abgelegt. |
| 19 Gateway | FL_5Q0907530AJ_1244_S | 2 von 2 | Klartext (DATA 966 499 B, DRIVE 752 B) |
| 42 / 52 Türen | FL_5Q0959593E / 5Q0959592E 0041, 0042 | 2 von 2 | Klartext |
| 44 Lenkhilfe | FL_3Q0909144JH1/JH2/JH7_5063 | je 1 von 1 | Klartext |
| 55 LWR | FL_5Q0907357___0080 | 3 von 3 | Klartext |

### Nachsuche Motor und Kombi (07.12.2026)

Geprüft wurde, ob ein öffentliches Verfahren die Methoden `AA` (Motor) und `11`/`01` (Kombi) öffnet. Ergebnis: nein.

- [TheFlashBold/VW_Flash](https://github.com/TheFlashBold/VW_Flash) (Fork mit Modulen `edc17c64`, `edc17`, `dq500`, `eps_mqb`, `gateway_mqb` u. a.)
  kann EDC17C64-Blöcke nur mit Methode **`A1`** öffnen (LZSS10 + wiederholtes XOR mit dem bekannten Schlüssel `BiWbBuD101`).
  Unsere Motordatei 04L906026BS 7611 nutzt **`AA`**. Das XOR mit `BiWbBuD101` ergibt weiter Entropie 8,0 und keinen Klartext.
- Methode `AA` bedeutet bei VAG in der Regel LZSS + **AES-128** mit steuergerätespezifischem Schlüssel und IV
  (VW_Flash-Issue [#108](https://github.com/bri3d/VW_Flash/issues/108); im Fork als AES-128-CBC beim DQ500 dokumentiert).
  Passend dazu sind alle Motor- und Kombiblöcke ein Vielfaches von 16 Byte.
- Alle 14 in VW_Flash und dem Fork veröffentlichten AES-Schlüssel und IVs (`werkzeuge/oeffentliche_aes_schluessel.txt`)
  wurden in CBC (jede Schlüssel/IV-Kombination) und ECB gegen Motor-FD_02, Kombi-FD_7DATA und Kombi-FD_1DRIVER getestet
  (`werkzeuge/schluessel_test.py`). Kein Treffer: Entropie bleibt bei 7,98 bis 8,0.
- Der Schlüssel steckt im Bootloader des jeweiligen Steuergeräts. Andere Projekte holen ihn aus einem Bootloader-Auslesen
  (z. B. [dspl1236/vag-tcu-tools PR #6](https://github.com/dspl1236/vag-tcu-tools/pull/6), Schlüssel-Import für ZF-„AA“-Getriebe).
  Für die Entschlüsselung bräuchte es also ein Auslesen von Motorsteuergerät bzw. Kombi (Bench-/Bootmodus) und darin die AES-Konstanten.
- Kommerzielle bzw. Online-„FRF to BIN“-Konverter versprechen das, nennen aber kein Verfahren und erfordern das Hochladen der Datei.
  Nicht genutzt.

### Hinweise zur Zuordnung

- **Lenkhilfe 44**: Die drei Dateien sind Teile/Varianten desselben Stands 5063 (ZF Lenksysteme). JH1 (462 848 B) und JH2 (53 248 B)
  geben in der Kennungsprüfung ausdrücklich `3Q0909144J` und `3Q0909144H` frei und akzeptieren den Ausgangsstand 5063.
  JH7 (24 576 B) gibt nur `5Q0909144YM`, `5Q0909144R`, `3Q0909144H` frei und akzeptiert bis 5061. Offen: Die
  HW-Versionsliste der ODX (`H12 H13 H16 H18 H19 119`) enthält die im Scan gezeigte Kennung „505“ nicht; „505“ ist im
  VCDS-Feld vermutlich keine HW-Version, das ist nicht geprüft.
- **Gleichnamige FRF mit unterschiedlichem Hash** (z. B. `FL_5Q0907530AJ_1244_S.frf` und `(1)`): Der Container unterscheidet sich, der
  entschlüsselte ODX-Inhalt ist byteidentisch. Deshalb gibt es im Ordner `entschluesselt` nur ein Ergebnis je ODX.
- **Kombi 17**: Im Auto läuft 6420, hier liegt 6430. Laut ODX-Freigabe ist 6420 ein zulässiger Ausgangsstand.

## Datensätze (`datensaetze/`)

| Datei | Adresse | Datensatz | Bezug zum Auto |
|---|---|---|---|
| `42_5Q0959593E_V03935255QX_Spiegel_anklappen.xml` | 0x42 | V03935255QX 0001 | Fahrertür 5Q0959593E (Spiegel anklappen) |
| `52_5Q0959592E_V03935255RJ_Spiegel_anklappen.xml` | 0x52 | V03935255RJ 0001 | Beifahrertür 5Q0959592E (Spiegel anklappen) |
| `76_5Q0919294K_Golf7_V03935236FM.xml` | 0x76 | V03935236FM 0001 | Einparkhilfe 5Q0919294K (im Auto unter Adresse 10) |
| `47_5Q0035456_GolfR_V03935254VB.xml` | 0x47 | V03935254VB 0001 | Verstärker 5Q0035456 (gleiche Teilenummer, Golf-R-Abstimmung) |
| `55_5Q0907357_GOLF7.rar` | 0x55 | – | LWR 5Q0907357; Solid-RAR, nur `endModules.xml` lesbar |
| `19_5Q0907530AJ_8V0909515K_0065.xml` | 0x19 | 8V0909515K 0065 | Gateway 5Q0907530AJ, Datensatz aus Audi-Konfiguration |
| `19_5Q0907530AF_AJ_1224_1244_8V0909515K_0066_RS3_FPA_SS.xml` | 0x19 | 8V0909515K 0066 | Gateway AF/AJ 1224/1244, RS3-Konfiguration |

Der Originaldatensatz des Gateways (V03935232TG 0001) und die übrigen Originaldatensätze fehlen.

## Bewusst nicht übernommen (mit Grund)

| Datei(en) | Grund |
|---|---|
| `FL_5Q0907530AF_1224_S*.frf`, `FL_5Q0907530AD_2227_S.*` | Andere Gateway-Teilenummern (AF, AD); im Auto steckt AJ. Liegen weiter im Gesamtarchiv des RE-Repos. |
| `FL_5G0920871___2170_E.*`, `FL_7N0920880N__2030_S.odx.zip`, `FL_5F0920790A_1710___S.odx` | Andere Kombiinstrumente (5G0 920 871 Golf, 7N0 Sharan/Alhambra, 5F0 Seat); im Auto 5G1 920 757 A. |
| `FL_5Q0980653G__0060.*`, `MFK_5Q0980653G_0060_extracted.zip` | Frontkamera MFK; laut Scan nicht verbaut (A5 fehlt). |
| `FL_5G0907080B/C/D_*.frf`, `FL_5G0907427C/D_*.frf` | Teilenummern kommen im Scan nicht vor. |
| Datensätze `0047_*5Q0035456A*`, `47_OE_5Q0035456A*`, `Dataset 47 *5Q0035456A*`, `19_5Q0907530AF_2227_*` | Verstärker-Variante 5Q0035456**A** bzw. Gateway AF, im Auto 5Q0035456 bzw. AJ; Dateinamen enthalten zudem fremde Fahrgestellnummern. |
| `MST2_EU_VW_ZR_P0480T-3G0919360QQ.7z` (+ entpackter Ordner) | MIB2-Firmware für ein anderes Radio (Zulieferer ZR, 3G0 919 360 QQ); das Auto hat das Delphi-Radio 3Q0 035 864 A. |
| `DiscoverMedia2_EU-DL2_2710_V24.7z` | Navigationskarten, keine Steuergerätefirmware. |
| `kurz_dump1_EMB_*.bin`, `aaw1-cs317-*`, `archive-2026-11-30-*.zip` | Geräte-Dumps bzw. private Sicherungen, keine OEM-Flashdateien. |
| Original-VCDS-Protokoll | Enthält Fahrgestellnummer, Kennzeichen und Seriennummern; hier nur die bereinigte Tabelle. |

## Große Dateien

Zurzeit ist keine Datei größer als 40 MB (größte: Kombi-ODX 29,3 MB), deshalb ist nichts geteilt.
Kommt später eine größere Datei dazu, wird sie wie im RE-Repo abgelegt:

    split -b 40M -d <Datei> <Datei>/part-          # Teile part-00, part-01, ...
    (cd <Datei> && sha256sum part-* > SHA256SUMS)
    sha256sum <Datei> > <Datei>/GESAMT.sha256

    # Zusammensetzen und prüfen
    cd <Datei> && sha256sum -c SHA256SUMS && cat part-* > ../<Datei> && cd .. && sha256sum -c <Datei>/GESAMT.sha256

## Verwendete Projekte

- [bri3d/VW_Flash](https://github.com/bri3d/VW_Flash) – FRF-Entschlüsselung, ODX-Blockextraktion, LZSS, DQ250-Krypto (GPL-3.0).
- [bri3d/sa2_seed_key](https://github.com/bri3d/sa2_seed_key) – SA2-Seed/Key-Skripte der ODX (`SECURITY-METHOD`), zum Verständnis der Flash-Sitzung.
- [DelphiMIB2_ReverseEngineering](https://github.com/SaulGoodman1337/DelphiMIB2_ReverseEngineering) – Gateway-Auswertung (`docs/kombi-vze-mfa/gateway-nachladbares-routing.md`, `tools/gw-routing`), Gesamtarchiv `firmware/auto-golf7-gtd`.
