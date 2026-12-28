package redact

// Made from testdata/lexicon.txt by TestLexicon. Every entry is a word without accents and
// ending, what it is (see lexFlags), and Z if no ending may follow.
const lexicon = " " +
	"aberturaMZ abgelaufenX acarFYZ acariFYZ accesMZ accesoMZ accessMZ accessoMZ acessoMZ acmaMZ activacaoMZ activacionMZ activareMZ activatM " +
	"activationMZ activeerM activeringM adalahLZ adgangM adgangskodeFP adgangsordFP adminMZ aegunX aizmirsX ajtajaDMZ ajtoDMZ aksesMZ aktibazioM aktivacM " +
	"aktivacijM aktivalM aktivasiMZ aktivasyonMZ aktivatsM aktiveerimisM aktiveringM aktivierM aktivizacijasMZ aktivizimM aktivointiM aktyvavimoMZ " +
	"aktyvinimoMZ aktywacM akyrX alarmDM alarmaDMZ alarmataDMZ alarmeDM alirM allagX allarmeDMZ allweddFYZ almacenMZ alterX anaMZ anahtarFY anaktisM " +
	"anderXZ andraXZ angeVZ anmeldeM anmeldedatenFP annaVZ answerVZ anybodyCZ anyoneCZ aperturaMZ apningsMZ approvalMZ approveMZ apstiprinajumaMZ arLZ " +
	"archiveMZ areaXZ armMZ aruldCZ asfaleiM askendCZ askujtCZ askushCZ atblokesanasMZ ateMZ aterstallningM ativacaoMZ atjaunosanasMZ atkomstM atkurimoMZ " +
	"atrakinimoMZ atslegaFYZ atslegasFYZ atsleguFYZ atticDMZ attivazioneMZ authenticatorM authorisMZ authorizMZ autoryzacM avaimenFYZ avaimetFYZ avainFYZ " +
	"avaldaCZ avamisM avarijnM avausM avslojC awaryjnM ayLZ ayerXZ backupMZ badgeM bagikanCZ baigX barXZ barcodeXZ barcodesXZ barrasXZ barreXZ barresXZ " +
	"barrierDMZ baruXZ basementMZ beiguX bejelentkezM bekraeftM bekraftM bekreftM belepM berikanCZ berreskuratM beseLZ besedaFWZ bestatigM beveiligM " +
	"bevestigM bezbednosM bezopasnostM bezpecnostM bezpekM bezpieczenstwaMZ bijaLZ bilaLZ biloLZ biuraMZ bizalmasC biztonsagM bledneXZ blednyXZ boloLZ " +
	"bootMZ bootstrapMZ bramaDMZ bramyDMZ brankasDMZ branyDMZ brzmiLZ budetXZ bueroMZ buildXZ bureauMZ burglarDM buroMZ buvLZ buvoLZ buzzerDMZ bylLZ " +
	"byloLXZ cabinetDM cadanganMZ caducX cajaDMZ cajeroMZ cambiX cancelaDMZ cancelloDMZ candadoDMZ canviX caretakerMZ cashierMZ cassaforteDMZ ceLZ " +
	"celesFYZ celesiFYZ cellarDMZ changerXZ chapterXZ charactersXZ chaveFYZ chavesFYZ checkoutMZ cheiaFYZ cheieFYZ cheileFYZ chiaveFMYZ chiaviFYZ " +
	"cijferslotDM citofonoDMZ claimMZ clauFYZ clausFYZ claveFYZ clavesFYZ cleFYZ clefFYZ clefsFYZ clesFYZ codFKZ codeKZ codesKZ codewordP codewortFP " +
	"codiFKZ codiceFKZ codiciFKZ codigoFK codisFKZ codulFKZ coduluiFK coduriFKZ coffreDMZ cofreDMZ colorXZ colourXZ combinacaoFKZ combinacionFKZ " +
	"combinaisonFKZ combinatiaFKZ combinatieFKZ combinationDKM combinazioneFKZ comboKZ commitXZ communiquezCZ compartaC compartasCZ comparteCZ " +
	"comparteixiCZ comparteixisCZ compartilharCZ compartilheCZ compartirCZ compartiuCZ componiVZ composerVZ composezVZ comprimentoXZ condividC confermaMZ " +
	"confidencialC confidentialC confidentielC confidenzialC confirmM confirmacaoMZ confirmacionMZ confirmareMZ confirmationM connexionMZ contrasenaFP " +
	"contraseniaFP contrasenyaFP contrasinalFP conviteMZ countryXZ couponK courierMZ coverageXZ credPZ credenciaiFP credencialFP credentialP " +
	"credenzialiFP credsPZ cumFWZ currencyXZ cuvantFWZ cuvantulFWZ cyfrinacholMZ cyfrinairFP cykelrumDM daLZ dalietiesCZ dalinkitesCZ darfXZ daruratMZ " +
	"debeXZ debenXZ deblocageMZ deblocareMZ decryptM deelCZ degilXZ degistirX deilduCZ delCZ delaCZ deleCZ delenCZ deliCZ deliteCZ delitesCZ delkaXZ " +
	"deniedXZ dereDMZ deresDMZ desblokeoM desbloqueM desbloqueigMZ desbloqueioMZ desbloqueoMZ deurDMZ deveXZ devemXZ deverrouillDM devonoXZ dezvaluitiCZ " +
	"dialVZ dialingVZ dialsVZ digaVZ digicodeDM digitaVZ digitareVZ digiteVZ dijeliCZ dijeliteCZ dimenticX diogelM dirLZ disarmDM discloseS discountMZ " +
	"distribuitiCZ ditesVZ divulgC divulguC divulgueCZ dlinaXZ dlinneeXZ dlugoscXZ dlzkaXZ dogrulamaMZ doitXZ doiventXZ dolzenXZ dolzinaXZ dolznaXZ " +
	"domofonDM doorDMZ doorgevenCZ doorsDMZ doorvertellenCZ dorDMZ doraDMZ doraisDMZ dorenDMZ dorrDM dostapM dostepM dostepuMZ dostopM dostupM dovernC " +
	"dovzynX drosibasMZ druckVZ druckenVZ drwsDMZ drzwiDMZ duhetXZ duineCZ duljinaXZ dulzinaXZ dumaFWZ duressM duruDMZ durvisDMZ durvjuDMZ durysDMZ " +
	"duvernC duzinaXZ dverDMZ dvereDMZ dverejDMZ dveriDMZ dverimDMZ dyraDMZ eLZ eenmaligM egiaztaM egyszerM einaiLZ eingabeV eingangDMZ eingebenV " +
	"einladungM einmalM eintrittM eisodM elevatorDM elfelejtX ellenorzM ellerXZ emergenciaMZ emergencyM empisteutC enableMZ endreX energopoiM engangM " +
	"engangsM engumCZ enkratnM enrolM enterVZ entersVZ entradaMZ entranceMZ entreeMZ entrezVZ entryMZ entsperrDM eochairFYZ epalitM epalithM epibebaioM " +
	"epivevaioM erLZ eraLZ ereysirFPZ erforderlichX erisimM erratX errorXZ errorsXZ ervenytelenXZ esLZ esaldiFWZ escrevaVZ escribaVZ escribeV " +
	"escritorioMZ eshteLZ esquecX estLZ esteLZ etaitLZ etkinlestirmeMZ etoLZ exitXZ exitsXZ expirX expiratXZ expireXZ expiredXZ faibleXZ failedXZ faireMZ " +
	"faleVZ falschX fehltX feilXZ felaktigX feldXZ felderXZ feloldasM feloldoM fiscaleXZ fjalaFWZ fjaleFWZ fjalekalimFP flightXZ foremanMZ forkertX " +
	"formatiVZ fortroliC fortroligC forwardSZ fraasFWZ frasFWZ frasaFWZ fraseFWZ frasenFWZ frasesFWZ frasiFWZ frazaFWZ frazeFWZ frazuFWZ freigabeM " +
	"freischaltM fshehteMZ fuerteMZ furahaFPZ furtkiDM gabuarXZ gakoFYZ gakoaFYZ gantiXZ garageDM garagenDM garumsXZ gastMZ gateDMZ gaxtnabarFP geandertX " +
	"gecersizXZ geheimM geheimnisFP geheimwortFP geheimzahlFP gendannelseM gepeldVZ gerbangDMZ gerkuzhFP gertremenFP geslaFPZ gesloFPZ geslomFPZ gesluFPZ " +
	"gespeichertXZ gibVZ girVZ girinVZ girisM giveSZ gizliM gizlidirCZ gjatesiaXZ gjenopprettingM glasiLZ glemtX glomtX glowneMZ godFKZ govoriCZ " +
	"govoriteCZ gresitX gresnaXZ guardMZ guestMZ guvenlikMZ haengelasDM halytDM hanglasDM hangslotDM harrX harusXZ haselFPZ haslaFPZ hasleFPZ haslemFPZ " +
	"hasloFPZ haslowaFPZ hataliXZ hausturDM hecCZ heisstLZ helyreallitM hemligM hemmeligM hengelasDM herstelMZ herstelcodeM heselFPZ heslaFPZ hesleFPZ " +
	"heslemFPZ hesloFPZ heslomFPZ heslovyFP hibasXZ hinterturDM hitzFWZ homekitDM hosszXZ hozzaferM hranitsaXZ hrimatokivDM httpXZ httpsXZ hyrjM ialahLZ " +
	"ibahagiCZ icinXZ identifiantsFP idiLZ ieejasMZ iejimoMZ ifadeFWZ ikkeXZ ilgisXZ immeubleDMZ impartasitiCZ incorectX incorrectX incorretX indtastVZ " +
	"ineLZ ingenCZ ingreseVZ ingresoMZ ingressoMZ inicioMZ inlogM inloggM inloggegevensFP innloggingM inoriCZ inputVZ inserireVZ inserisciVZ insiraVZ " +
	"inteXZ intercomDM interphoneDMZ intrareMZ introduceVZ introducetiVZ introduzaVZ introduzcaVZ invalidX invalideX invitacionMZ invitationM inviteMZ " +
	"invitoMZ invoerenVZ ipaalamCZ iphasiwediFP irLZ irdVZ irjaVZ isLZ ishteLZ isodM issueXZ istLZ istekX itanLZ itemXZ izmenX izpaudC jaaCZ jabutXZ " +
	"jagaCZ jagageCZ jakaaCZ jamaisCZ janitorMZ jaunaXZ jeLZ jednokratM jednorazM jednorazowM jeligeFP jelmondatFP jelszavFP jelszavaFPZ jelszoFP " +
	"jelszotFPZ jestLXZ joinMZ juurdepaasM kahitCZ kalmarsirriFPZ kaneisCZ kanenaCZ kanenanCZ kaninoCZ kaninumanCZ kannXZ kantoorMZ kapiDMZ kapijDM " +
	"kapininDMZ kapuDMZ kapukodDM kasaDMZ kasaforteDM kasaninDMZ kassakaapDM kassaskapDM kassiererMZ kataFWZ katakunciFPZ katalaluanFP katasandiFP " +
	"keamananMZ kedaluwarsaXZ keistiXZ kelimeFWZ kelimesiFWZ kellXZ kellegiCZ kellelegiCZ kellerDMZ kenellekaanCZ kenenkaanCZ kennungFKZ kennwortFP " +
	"kerroCZ kertaMZ kertakayttoM ketikVZ keyYZ keyboxDMZ keyholderMZ keypadDM keyphraseP keysYZ kifejezesFWZ kilitM kimseC kimseyeCZ kimseyleCZ " +
	"kinnitusMZ kirjautumM kirjoitaVZ kleidiFYZ kleidiaFYZ klicFYZ kliceFYZ klicekFYZ klicemFYZ klidiFYZ kljucFYZ kljucaFYZ kljucemFYZ kljuceviFYZ " +
	"kljuciFYZ klucFYZ klucaFYZ kluceFYZ kluciFYZ klucomFYZ klucutFYZ kluczFYZ kluczaFYZ kluczeFYZ kluczemFYZ kluisDMZ klyuchFYZ klyuchaFYZ klyuchiFYZ " +
	"knappaVZ kodFKZ kodaFKZ kodaiFKZ kodasFKZ kodatFKZ kodeFK kodeaFKZ kodelasDM kodemFKZ kodenFKZ kodenyaFKZ kodeordFP koderFKZ kodiFKZ kodigoFKZ " +
	"kodigongFKZ kodikoFKZ kodikoiFKZ kodikosFKZ kodikosprosbasisFP kodikouFKZ kodinFKZ kodinnFKZ kodjaFKZ kodlarFKZ kodlariFKZ kodlasDM kodnyaFKZ " +
	"kodoFKZ kododFKZ kodokFKZ kodomFKZ kodotFKZ kodovM kodoveFKZ kodoviFKZ kodovoeslovoFP kodowFKZ kodsFKZ koduFKZ kodunFKZ kodunuzFKZ kodusFKZ kodutFKZ " +
	"kodyFKZ koinopoiC kombinaciaFKZ kombinaciyaFKZ kombinasiFKZ kombinasjonFKZ kombinationFKZ kombinatsiyaFKZ konfidencialC konfidencijnC konfidensielC " +
	"konfidentielC konfidentsiaalC konfidentzialC konfirmasiMZ konfirmimM kongsiCZ kontrasenyaFPZ koodFKZ koodiFKZ koodiaFKZ koodidFKZ koodinFKZ " +
	"kooditFKZ kopigojietCZ kotaFKZ kotanFKZ kotelezoXZ kraevesXZ kravsXZ krevesXZ ksehasX ksekleidomM ksexasX kufikiaMZ kufunguaMZ kuingiaMZ kulcsFYZ " +
	"kulcsaFYZ kulcsokFYZ kulcsotFYZ kumpirmasyonMZ kunciFPYZ kuncinyaFYZ kupiasozFP kupiyaFP kurtarmaMZ kushirikiCZ kwdikoFKZ kwdikosFKZ laengdeXZ " +
	"lagerMZ laluanMZ langXZ langdXZ langeX larmDM larwmDMZ latosXZ lauseFWZ lautenLZ lautetLZ leakSZ legalabbXZ lejartXZ leksiFWZ lengdeXZ lengteXZ " +
	"lengthXZ lexiFWZ leyniM licenM licencaMZ licenceMZ licenciaMZ licencnM licencyjnM licensM licentaMZ licentieM licenzaMZ licenziM liftMZ ligipaasM " +
	"ligmX lihimMZ lineXZ linesXZ lisansMZ lisensM lisenssiM lizenzM llaveFYZ llavesFYZ lockMZ lockboxDMZ lockerDM locksmithMZ loesungswortFP loginMZ " +
	"logonMZ logowaniaMZ longitudXZ longueurXZ loseSZ losenfrasFP losenordFP losenordetFP losungswortFP loyniordFP lozinkFP lozinkaFPW lozungswortFP " +
	"lucchettoDMZ luidtLZ lukituksenMZ lunghezzaXZ lungimeXZ luottamukselC lupaXZ lyderLZ lykillFYZ lykillinnFYZ lykilordFP maestraMZ magazijnMZ " +
	"magazynuMZ magazzinoMZ magicMZ magicaMZ magiqueMZ magischM mailboxDM mainitXZ maintenanceM maitreMZ managerMZ mancanteXZ marqueVZ masteXZ masterMZ " +
	"masterparM masukMZ masukkanVZ matkhauFP maxfiysoFP mdpFPZ megerositM megosztC memberMZ merksatzFP mesterMZ mestraMZ mfaMZ mikosXZ mindestX mindstXZ " +
	"minimX minimaalXZ minimalXZ minimalnX minimumXZ minstXZ minutesXZ mirasteitC mirazestC missingXZ mistikM mlangoDMZ modifierXZ modositX moetXZ " +
	"moetenXZ moirasteitC moirazestC mondatFWZ monddVZ monousoMZ moraXZ motFWZ motdepasseFP motsFWZ mottoFWZ mountMZ msemoFWZ msimboFKZ mtuCZ musiXZ " +
	"mussXZ mussenX musytX muszaXZ muudaXZ mynediadM mystikM naberiVZ naberiteVZ nacisnijVZ nadieCZ nagonCZ napacnX napisVZ napisteVZ nappaileVZ naujasXZ " +
	"nazmiVZ nazmiteVZ ndaniCZ ndryshX neatskleisCZ nebCZ nedalietiesCZ nedejstvitX nedijsnX neinumCZ neizpaudC neniXZ neniuCZ neniunCZ nennenVZ nenntVZ " +
	"nenoFWZ nenosiriFP neosXZ nepareizX neplatnX neposilC neprezraC neprozraC neraXZ nesdilC nesidalC nespravnX nessunoCZ neteisingX netocnX neuesX " +
	"nevazecX neveljavnX neverenXZ nevernyiXZ nevernyjXZ nevienamCZ nevirnX nezdielC niLZ nichtXZ niekamCZ niemandC niepoprawnX nieprawidlowX nietXZ " +
	"nieuwX nihceCZ nihtoCZ nijeXZ nikdoCZ nikogoCZ nikojCZ nikomCZ nikomeCZ nikomuCZ nikomurCZ niktCZ niktoCZ nimanuiCZ nimeniCZ ninguCZ ninguemCZ " +
	"nobodyCZ noenCZ nogenCZ nogleFYZ noglenFYZ noglerFYZ nokkelFYZ nokkelenFYZ noklerFYZ noodMZ noodcodeM notausM notfallM nouaXZ nouveauXZ nouzM novaXZ " +
	"novataXZ noveXZ noviXZ novoXZ novogoXZ novyXZ novyiXZ novyjXZ noweXZ nowyXZ nudzM nuevaXZ nuevoXZ nuovaXZ nuucMZ nuucugFP nyckelFYZ nyckelnFYZ " +
	"nycklarFYZ nyitoMZ nyomdVZ nyttXZ nywilaFPZ obaveznX obazatX obbligatoriX oberturaMZ oblidX obligatoireXZ obligatoriX obnovM obrigatX odblokovM " +
	"odblokowaniaMZ odblokujM odemknM odemykM odklepM odnorazovM odomknM odomykM odzyskiwaniaMZ officeMZ offnungM oficinaMZ ogiltigX oliLZ olmaliXZ " +
	"olvidX onLZ onayMZ onetimeMZ ongeldigX onjuistX ontgrendelM openMZ openingMZ openingsMZ opensMZ operatorMZ oplasningM opnieuwXZ oporavM oppgiVZ " +
	"opplasingM oppningMZ ordFWZ orderXZ ordetFWZ oroigbaniwoleFPZ oryggisM osszaCZ oszdCZ otkljucM otklucM otkrivajC otkrytiM otpMZ oturumMZ oublieX " +
	"ouvertureM ouvrirMZ ovenDMZ overovM overrideM oviDMZ paasyM padlockDMZ pageXZ pagpasokMZ painaVZ pairWZ pairingMZ pakeistiXZ palabraFWZ palabrasFWZ " +
	"palautusM palavraFWZ palavrapasseFP palavrasFWZ paljastaCZ pamirsX panicMZ panjangXZ paraulaFWZ pariralaFWZ parkingDMZ parolFMPZ parolaFPW " +
	"parolalarFP parolasiFP parolataFP paroleFPWZ paroleiFPZ parolemFPZ parolesFPZ paroleyFPZ paroliFPZ paroliteFPZ parolnayaFP paroluFPZ parolyaFPZ " +
	"parolyuFPZ paroolFP parooliFPZ paroolidFPZ partagerC partagezC partajatiCZ partekatuCZ partilharCZ partilheCZ pasahitzFP pasfhocalFP pasoMZ passMSZ " +
	"passcodeP passeMZ passerM passfraseFP passoMZ passordFP passordetFP passphraseP passwdP passwerdFP passwordP passwordlessXZ passwordnyaFPZ " +
	"passwortFP passworterFP passwuertFP pasteSZ pasvortFP pasvortoFPZ paswoordFP patvirtinimoMZ paylasmaC paylasmayinCZ peabXZ pembukaMZ pemulihanMZ " +
	"pengeskabDM peredavajteCZ perevirM personneCZ phraseW phrasesWZ pidtverdzM piekluvesMZ pikkusXZ pinKMZ pincodeFK pinsKZ pintoDMZ pintuDMZ pitaaXZ " +
	"pituusXZ podajVZ podezdDMZ podtverzdM podtverzhdM pogresnX poortDMZ porchDMZ pordaMZ portXZ portaDMZ portailDMZ portaoDMZ portasDMZ porteDMZ " +
	"portenDMZ porterMZ portillonDMZ portinDMZ portonDMZ portoneDMZ porttiDMZ postSZ postalXZ postaleXZ postleitzahlX poswiadczenFP potekloXZ potrditM " +
	"potvrdM potvrzM potvurzdM potwierdzM poufnC poveritelnC poverljivC povidomlajteCZ povinnX povjerljivC povynenXZ powiedzVZ pozabX premiVZ prepeiXZ " +
	"preveritM prieigosMZ prihlasM prihlasovaciudajeFP prijavM printSZ prisijungimoMZ pristupM pritisniVZ privadCZ privadaCZ privadoCZ privatCZ privataCZ " +
	"privatelyCZ privatnC privatoCZ priveCZ priveeCZ productXZ promenX promijenX promoMZ pronunciaVZ prosbasM prosvasM proverocnM provisionM provjerM " +
	"prozraditCZ prywatnC przekazujCZ publishSZ puertaDMZ pukMZ pulseVZ punchVZ pwPZ pwsPZ qapiDMZ qasjeMZ quoteVZ qupiasozFP rahasiaMZ rahasiakanCZ " +
	"raktaFYZ raktasFYZ raktoFYZ razblokirovM razglasC razkriC recFWZ recenicaFWZ reciVZ recoverMZ recoveryMZ recuperacaoMZ recuperacionMZ recuperareMZ " +
	"recuperationMZ recuperoMZ redeemM redefinX regelnXZ registrationM reimpostX reinitialisX rekniVZ releaseMZ repeatSZ requeridX requisXZ rescueMZ " +
	"reservM reserveM resetareXZ resetowX respaldoMZ responseXZ restablecX restoreMZ returnXZ returnedXZ returnsXZ revealSZ reveleCZ revisionXZ rezervnM " +
	"riasztoDMZ richtlinieX rijecFWZ rikuperimM riservatC rivelC rochtanaMZ roomXZ ropCZ rosszXZ rozblokM rundaMZ saetningFWZ safeDMZ safeschlossDM sagVZ " +
	"sageVZ saisirV saisissezV sakerhetM salaMZ salahXZ salaiMZ salainenMZ salaisenMZ salajaneMZ salajaseMZ salalauseFP salasanaFP salasanatFP salasonaFP " +
	"salitaFWZ sanaFWZ sandiFMPZ sanoVZ santoysenaFP saraLZ sarbideM satzFWZ saugosMZ saugumoMZ sauvegardeMZ sayVZ saysVZ sbloccoMZ sbrosX scadutX " +
	"scharfMZ schimbX schliessfachDM schluesselFY schlusselFY schlusselwortFP schrankeDM scratchMZ screenshotSZ scrietiVZ scriviVZ sdelujteCZ sdilejCZ " +
	"sdilejteCZ sebarkanCZ secondsXZ secoursMZ secretM secretaMZ secretaryXZ secretasMZ secreteMZ secretoMZ secretsMZ sectionXZ securitateMZ securiteM " +
	"securityM seedMZ sefDMZ sefaDMZ segretM segurancaMZ seguretatMZ seguridadMZ segurtasunM seifDMZ seifaDMZ seifasDMZ seifiDMZ seifoDMZ seifsDMZ " +
	"seiteneingangDM sejfDM sejfaDMZ sekaliMZ sekretM sekretnM sekretuM sendSZ senhaFPZ senhasFPZ senkinekCZ senkivelCZ seraLZ sesameWZ sesiapaCZ " +
	"sesionMZ setpointMZ setupMZ shareSZ sharedSZ shedDMZ shifrFKZ showSZ shownSZ shperndaC shprehjaFWZ shutterDMZ siVZ siapaCZ siapapunCZ sicherXZ " +
	"sicherheitM sicherungM sicurezzaMZ sifirlaX sifrFKZ sifraFPZ sifreFP sifromFPZ sifruFPZ sigVZ signalizacM signalizacijDM signinMZ siguranostM " +
	"siguriM sigurnosM sigurnostM sikkerhedM sikkerhetM sikretoMZ silenceMZ sinthimatikFP sintimatikFP sinumanCZ siriMZ sisselogimisM skaduarXZ skalXZ " +
	"skaziVZ skiftXZ skrivVZ skrivnM slaVZ slabyiXZ slabyjXZ slandalaMZ slaptM slaptafrazFP slaptazodFP slepenM sleutelFY sleutelkluisDM slosiloFYZ " +
	"slovaFWZ slovoFWZ slovosucetanieFW slowaFWZ slowoFWZ smenX smsMZ sollXZ sollteXZ sonaFWZ soobsajCZ soobsajteCZ sortXZ sourceXZ soyleVZ soylemeyinCZ " +
	"sozFWZ sozcukFW spatneXZ spatnyXZ spodelajteCZ spodeljajteCZ spremenX spruchFWZ staffMZ stataXZ statusXZ stewardMZ stiskniVZ storageDMZ storeroomMZ " +
	"strengCZ strichcodeX strongboxDMZ sudoMZ supervisorMZ supervisoreMZ suresiXZ susiFYZ synagermDM syndesM synthimatikFP syntimatikFP syotaVZ szefDMZ " +
	"szefnekDMZ szoFWZ szyfrFKZ szyfruFKZ taasteMZ taemnM taenMZ tainMZ tainaMZ tainotoMZ tainyiMZ tajnM tajnaMZ tajnaaMZ tajniaMZ tajnoeMZ tajnotoMZ " +
	"tajnyiMZ tajnyjMZ tanMZ tapVZ tapezV tartalekM tastVZ tastatiVZ taytyyXZ tecleVZ tecleeVZ tehlukesizlikMZ teilenCZ tekanVZ tekseferM tellSVZ " +
	"tenantMZ tesdiqMZ testXZ testsXZ ticketXZ tidakXZ tikVZ tilgangM tilgangsordFP tilltradeM timbreDMZ tippeV titkosM toLZ toegangM toegangswoordFP " +
	"toetsVZ torDMZ totpMZ trabvaXZ transactionMZ transmettreCZ trebuieXZ trecereMZ tresorDM trezorDM trunadC tryVZ tryckVZ trykVZ trykkVZ tuerMZ tuerrM " +
	"tunnuslauseFP tunnuslukuFP tunnussanaFP turDMZ turiXZ turnstileDM turoffnerDM turschlossDM turvaM tuslaVZ tuslayinVZ tvattstugDM typVZ typeVZ " +
	"typedVZ typesVZ typingVZ ubahXZ uberweisungM ucapkanVZ udlobetXZ udostepniajCZ ufficioMZ ufikiajiMZ ufunguoFYZ ugyldigX uhekordneMZ uitatXZ " +
	"ujawniajCZ uksDMZ ukseDMZ ukucajVZ ulazM unesiVZ unesiteVZ ungultigX unicoMZ uniqueMZ unlockDM unohdX unsealMZ unustaX unutX upisiVZ upplasningM " +
	"usageMZ usalamaMZ usdVZ useVZ usesVZ usimwambieCZ usingVZ usishirikiCZ ustarelXZ utgangX uthibitishoMZ utloptXZ uusiXZ uzunluX vaaditaanXZ vaaraXZ " +
	"vaarinXZ vahintaanXZ vahvistusM vaihdaXZ vaihtoXZ valeXZ validaXZ validationMZ valveDMZ valvesignalDM vanhentunX varLZ varaMZ varavDM vardsFWZ " +
	"varmennM varmistusM varnostM vartuDMZ vaultDMZ vautLZ vergessX vergetenXZ verifM verificaMZ verificacaoMZ verificacionMZ verificareMZ verificatieM " +
	"verificationMZ verificeringM verifieringM verifikasiMZ verifikimM verifiseringM verkeerdX verlopenXZ vermeyinCZ verplichtXZ verratC versionXZ " +
	"vertraulichC vertrouwelijkC verwalterMZ verwaltetXZ verwaltungX vetaFWZ veyaXZ vhidMZ vhodMZ vhodaMZ vhoduMZ videregivC vidnovlM virheellinenXZ " +
	"visitorMZ visszaallitM vkodaMZ voerVZ voltLZ voordeurDM vorhangeschlossDM vorotDMZ vosstanovlM votiFYZ votmeFYZ voucherK vratDMZ vrataDMZ vratataDMZ " +
	"vstopM vstupM vuzstanovM vvediVZ vvediteVZ vyprX wachtwoordFP wachtwoordenFP wachtzinFP wagwoordFP wajibXZ warLZ wardenMZ warehouseMZ wasLZ " +
	"watchwordP weitergebenC weitersagenC wejsciowM werdenXZ weryfikacM wiederherstellM wifiMZ wijzigX wirelessMZ withVZ wlanM wohnungMZ woordFWZ wordWZ " +
	"wordsWZ wordtXZ wortFWZ wpiszVZ wprowadzVZ wrongXZ wybierzVZ wygasX wymaganX xehasX xekleidomM yaituLZ yanlisXZ yazVZ yazinVZ yedekMZ yeniXZ " +
	"yeyoteCZ yourselfCZ yraLZ zaboravX zabravenaXZ zabravihXZ zabudX zabulX zabylXZ zabyliXZ zadejVZ zadejteVZ zahlencodeFP zahlenkombinationFK " +
	"zahlenschlossDM zaloznM zapasowM zapomX zapomniX zaporkaFP zaporkeFPZ zasilM zauberwortFP zaupnC zdanieFWZ zdielajCZ zdielajteCZ zdradzajCZ zegVZ " +
	"zeichenXZ zenLZ zhbllokimM ziffernfolgeFK zinFWZ zmenX zmianaXZ zmienX zminX zniLZ znieLZ zodiFWZ zodisFWZ zorunluXZ zostaloXZ zresetowX zugangM " +
	"zugangsdatenFP zugriffM zurucksetzX zutrittM "

// lexAt is where the words with each first letter begin, lexStart the set of their first three letters.
var lexAt = [27]uint16{1, 1079, 1606, 2833, 3821, 4443, 4804, 5247, 5625, 6201, 6394, 8213, 8921, 9579, 10587, 11172, 12941, 12976, 13547, 15507, 16216, 16603, 17397, 17713, 17731, 17803, 18253}

var lexStart = [512]uint64{
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x10202a000000a0, 0x8000002082, 0x0, 0x400000000000000, 0x218000000100000, 0x103202, 0x2086092,
	0x94020, 0x84000202028, 0x100000001c0e24, 0x200080002, 0x2000000000, 0x0, 0x0, 0x0,
	0xc029800000000, 0x0, 0x44c1e0000000000, 0x0, 0x420140000000000, 0x0, 0x20, 0x900000000000,
	0x0, 0x4000002, 0x444023000000000, 0x0, 0x100000000000, 0x0, 0x0, 0x0,
	0xc641400000000, 0x0, 0x100000000000, 0x0, 0x10040000000222, 0x0, 0x22, 0x60705000000000,
	0x0, 0x20, 0x44200000000000, 0x0, 0x84000000000, 0x0, 0x0, 0x0,
	0x4100000000000, 0x0, 0x46c52ac00000000, 0x0, 0x5ca48200000000, 0x0, 0x4200200, 0x4cb28000000000,
	0x0, 0x4a08000, 0x444330000000000, 0x20, 0x4000000000000, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x400000000000, 0x200020000000000, 0x8400000000000, 0x0, 0x1002000001060, 0x8001408b2,
	0x202, 0x12010a00440262, 0x8802, 0x0, 0x10200, 0x0, 0x0, 0x0,
	0x120000000000, 0x0, 0x130000000000, 0x0, 0x8000000000000, 0x2, 0x200, 0x4000000000000,
	0x0, 0x10000000022, 0x4002000000000, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x11c480400000000, 0x0, 0xd410a00000000, 0x0, 0x444000400000000, 0x22, 0x8022, 0x40001000000000,
	0x0, 0x20, 0x40002200000000, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x3c502000000000, 0x0, 0xc720800000000, 0x0, 0x10400400000000, 0x0, 0x0, 0x408200000000000,
	0x0, 0x202, 0x100000, 0x0, 0x4000000000000, 0x0, 0x0, 0x0,
	0x100000000000, 0x20000000002, 0x42000000220, 0x2, 0x0, 0x80000000000, 0x1200000000080, 0x59d2b8,
	0x102, 0x18810000000410, 0x22, 0x0, 0x0, 0x12000, 0x0, 0x0,
	0x20688600000000, 0x0, 0x8101000000000, 0x0, 0x0, 0x0, 0x0, 0x20000000000,
	0x0, 0x0, 0x20000000000000, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x19510000000000, 0x0, 0x214521200000000, 0x0, 0x4704000000000, 0x0, 0x2200620, 0x11e21000000002,
	0x0, 0x2000000022, 0xd724000000000, 0x1000000000, 0x0, 0x0, 0x0, 0x0,
	0x3450a000000000, 0x0, 0x3004c8200000000, 0x0, 0x40841c800000000, 0x0, 0x2, 0x60840a800000000,
	0x0, 0x0, 0x1ca0800000000, 0x0, 0x81000000000, 0x0, 0x0, 0x0,
	0x11c42a000000000, 0x0, 0xc208000010000, 0x2, 0xc480000000000, 0x0, 0x2, 0x34423000000000,
	0x0, 0x22000000000, 0x28000000200000, 0x0, 0x8400000000000, 0x0, 0x0, 0x0,
	0x421009c00000000, 0x0, 0x47dc21600040002, 0x0, 0x6d2800000000, 0x0, 0x0, 0xf088a400000000,
	0x0, 0x0, 0x20803000000000, 0x0, 0x90820800000000, 0x0, 0x0, 0x0,
	0x0, 0x45026, 0x400c824, 0x20000000240, 0x0, 0x0, 0x402200, 0x1004a2,
	0x1d020, 0x408000002008010, 0x40000400210800, 0x220, 0x0, 0x0, 0x0, 0x0,
	0x21c7a9200000000, 0x0, 0x4600200000000, 0x0, 0x10483000040000, 0x0, 0x0, 0x4fc809000000000,
	0x0, 0x6008220, 0x582400000000, 0x8000000000000, 0x0, 0x0, 0x0, 0x0,
	0x9000000000000, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x1800000000000, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x400090000000000, 0x0, 0x45b1a9800000000, 0x0, 0x480c0a00000000, 0x0, 0x0, 0x409800800000000,
	0x0, 0x0, 0x400000000000, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x2345ae000000000, 0x4010200041000, 0x1c4eec00000220, 0x0, 0xc58ca00218222, 0x4020200000000, 0x8002000008022, 0x624d00000000000,
	0x48002, 0x0, 0xd001000048222, 0x0, 0xc00000000000, 0x2008020, 0x0, 0x0,
	0x20d462200000000, 0x0, 0x85b0800000000, 0x0, 0x11381800000000, 0x0, 0x0, 0x14002000000000,
	0x0, 0x2200022, 0xc402000000000, 0x2, 0x1000000000000, 0x0, 0x0, 0x0,
	0x0, 0x200000022, 0x9000, 0x200000000200240, 0x10000000000020, 0x28000000000002, 0x2, 0x2892a0,
	0x10200, 0x10023200000000, 0x8000000001180, 0x0, 0x0, 0x200000, 0x0, 0x0,
	0x24530200000000, 0x0, 0x214000000000000, 0x0, 0xc001000008200, 0x800000000000, 0x0, 0x3c902000000000,
	0x0, 0x10000000000002, 0x400000000000000, 0x20, 0x1000000000000, 0x0, 0x0, 0x0,
	0x1c048800000000, 0x0, 0x4060000000000, 0x0, 0x14046000000000, 0x0, 0x2, 0x4810000000000,
	0x40200, 0x8000, 0x0, 0x0, 0x208400000000, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x90000000000, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x400420000000000, 0x0, 0x200401000000000, 0x0, 0x0, 0x0, 0x0, 0x20000000000000,
	0x0, 0x2, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x29111400000000, 0x0, 0x428000040202, 0x0, 0x404000000004, 0x0, 0x22000000000, 0xc001000000200,
	0x0, 0x20, 0x14008000000000, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
	0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
}
