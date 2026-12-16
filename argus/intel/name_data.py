"""Built-in name data (1.220.0): nicknames, name particles and very common names, in several languages.

Compiled for Argus from general knowledge of naming customs. It is a short list, not a census: it covers the
nicknames and particles investigators meet most, and the names so common that a match on the name alone says
little. Everything is lower case, without accents (as :func:`argus.intel.names.fold` leaves names).
"""

from __future__ import annotations


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


# A full name and its usual short forms. A nickname matches its full name (and the full name its nicknames), but
# two nicknames don't match each other: "Bill" and "Will" are both William, and often two different people.
_NICKNAMES = """
william: bill billy will willy liam
robert: bob bobby rob robbie
richard: rick ricky dick rich richie
james: jim jimmy jamie
john: jack johnny
jonathan: jon jonny
joseph: joe joey jo
thomas: tom tommy
charles: charlie chuck chas
edward: ed eddie ted teddy ned
michael: mike mikey mick mickey
christopher: chris kit
nicholas: nick nicky
anthony: tony
daniel: dan danny
matthew: matt
andrew: andy drew
benjamin: ben benny
samuel: sam sammy
alexander: alex alec sandy
alexandra: alex sandra sasha
elizabeth: liz lizzie beth betty bess eliza libby
margaret: maggie meg peggy greta
katherine: kate katie kathy kat
catherine: kate katie cathy
jennifer: jen jenny
patricia: pat patty trish
patrick: pat paddy
susan: sue susie
deborah: deb debbie
rebecca: becky becca
victoria: vicky tori
gregory: greg
stephen: steve
steven: steve
timothy: tim
peter: pete
frederick: fred freddie
henry: harry hank
lawrence: larry
leonard: leo len lenny
raymond: ray
ronald: ron ronnie
donald: don donnie
douglas: doug
gerald: gerry jerry
jeffrey: jeff
kenneth: ken kenny
nathaniel: nate nat
phillip: phil
philip: phil
vincent: vince vinny
zachary: zach zack
abigail: abby
dorothy: dot dottie
eleanor: ellie nell
josephine: jo josie
judith: judy
theodore: ted teddy theo
aleksandr: sasha sanya shura
aleksandra: sasha sanya shura
aleksey: alyosha lyosha
alexey: alyosha lyosha
dmitry: dima mitya
mikhail: misha
nikolai: kolya
sergey: seryozha
sergei: seryozha
vladimir: volodya vova
yevgeny: zhenya
evgeny: zhenya
konstantin: kostya
pavel: pasha
ivan: vanya
yekaterina: katya
ekaterina: katya
anastasia: nastya
maria: masha
natalya: natasha
natalia: natasha
tatyana: tanya
tatiana: tanya
yelena: lena
elena: lena
olga: olya
svetlana: sveta
lyudmila: lyuda mila
jose: pepe
francisco: paco pancho curro
ignacio: nacho
dolores: lola
concepcion: concha
guadalupe: lupe
guillermo: memo
enrique: quique
rosario: charo
rafael: rafa
manuel: manolo
antonio: tono toni
giuseppe: beppe pino peppe
luigi: gigi
alessandro: sandro
francesco: franco cesco
johannes: hans jens johann
josef: sepp jupp
friedrich: fritz
nikolaus: klaus
ulrich: uli
wolfgang: wolf
stefanie: steffi
gabriele: gabi
joao: joaozinho
mohammed: mo hamada
muhammad: mo
abdullah: abdo
"""
NICKNAMES: dict[str, set[str]] = {}
for _line in _NICKNAMES.strip().splitlines():
    _full, _, _short = _line.partition(":")
    for _nick in _short.split():
        NICKNAMES.setdefault(_full.strip(), set()).add(_nick)
        NICKNAMES.setdefault(_nick, set()).add(_full.strip())
FULL_NAMES = {line.partition(":")[0].strip() for line in _NICKNAMES.strip().splitlines()}

# Words that join a name rather than name a person: Arabic (al, bin), Dutch and German (van, von, der), Romance (de,
# da, del, dos, la). Optional when names are compared: "Mohammed Al Saud" and "Mohammed Saud"; "Maria de la Cruz"
# and "Maria Cruz". Kept when dropping them would leave a single word.
PARTICLES = _words(
    "al el bin ibn bint binti ben bte abu van von der den de da di du la le lo dos das del della dello ter ten y e zu"
)

# Very common surnames (the most frequent few dozen in the countries Argus is used for most) and given names.
COMMON_SURNAMES = _words("""
smith johnson williams brown jones garcia miller davis rodriguez martinez hernandez lopez gonzalez wilson anderson
thomas taylor moore jackson martin lee perez thompson white harris sanchez clark ramirez lewis robinson walker
young allen king wright scott torres nguyen hill flores green adams nelson baker hall rivera campbell mitchell
carter roberts davies evans wood watson cooper clarke james morgan hughes edwards harrison morris ward turner
phillips patel khan ali ahmed hussain shah singh kumar sharma gupta das devi mohammed muhammad hassan hussein
muller mueller schmidt schneider fischer weber meyer wagner becker schulz hoffmann bernard petit robert richard
durand dubois moreau laurent fernandez gomez rossi russo ferrari esposito bianchi romano colombo ricci marino
greco silva santos oliveira souza pereira costa ferreira rodrigues almeida lima ivanov ivanova smirnov smirnova
kuznetsov kuznetsova popov popova petrov petrova sokolov sokolova vasiliev vasilieva nowak kowalski kowalska
wisniewski wisniewska jong jansen vries berg bakker yilmaz kaya demir sahin celik wang li zhang liu chen yang
huang zhao wu zhou xu sun ma zhu hu guo he lin kim park choi jung tran le pham hoang sato suzuki takahashi
tanaka watanabe ito yamamoto nakamura
""")
# Surnames so common in their country (several per cent of everyone) that any given name with them is common.
VERY_COMMON_SURNAMES = _words("wang li zhang liu chen kim lee park nguyen tran le singh kumar")
COMMON_GIVEN = _words("""
james john robert michael william david richard joseph thomas charles christopher daniel matthew anthony mark paul
steven andrew peter george mary patricia jennifer linda elizabeth barbara susan jessica sarah karen nancy lisa
maria jose juan carlos luis antonio manuel francisco ana carmen mohammed muhammad mohamed ahmed ali fatima omar
hassan wei jing ying yan min hui ming jun lei anh minh linh thanh van thi hung alexander aleksandr sergey dmitry
andrey ivan anna olga elena natalia tatiana hans thomas andreas stefan marie jean pierre michel philippe nicolas
giuseppe giovanni marco francesco raj rahul priya amit sunil anil mehmet mustafa ji hyun young
""")
