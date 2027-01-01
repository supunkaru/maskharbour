"""Common given names in Australia, used to spot names without a label.

Names that are also everyday English or security words (Mark, Will, Grace, Chase) are left out.
"""

GIVEN = frozenset(
    """
    aaron abdul abdullah abigail adam adrian ahmad ahmed aidan aisha alan alana albert alejandro alex alexander
    alexandra alexis ali alice alicia alison allan amanda amelia amir amit amy ana anastasia andre andrea andrew
    angela angelo angus anh anita anjali ann anna anne annette anthony antonio anya archie arjun arthur ashley ashraf
    ayesha barbara belinda ben benjamin bernard beth bethany bianca bradley brendan brett brian bridget bruce bryan
    callum cameron carl carla carlos carmen carol caroline catherine cathy charles charlie charlotte chen chloe chris
    christian christina christine christopher claire clare claudia colin connor craig cynthia damien daniel daniela
    danielle darren dave david dean deborah deepak denise dennis diana diane diego dimitri dominic donna dylan ebony
    edward eileen elena eli elijah elizabeth ella ellen ellie emily emma eric erin ethan eva evelyn fatima felicity
    fiona frances francesca francis frank fraser freya gabriel gabrielle gareth gary gavin geoffrey george georgia
    geraldine gerard gillian giovanni glenn gordon graeme graham greg gregory guy hamish hannah harish harrison harry
    hassan heather helen henry hugh hugo hussein ian ibrahim imogen indira isaac isabel isabella isla ivan jack jackson
    jacob jacqueline jake james jamie jane janet janice jason jasmine jayden jean jeff jeffrey jenna jennifer jenny
    jeremy jesse jessica jill jim joan joanna joanne joel john jonathan jordan jose joseph josephine joshua joyce juan
    judith julia julian julie justin karen kate katherine kathleen kathryn katie keith kelly ken kenneth kerry kevin
    khalid kim kimberley kirsten krishna kristen kumar kyle lachlan lakshmi laura lauren leah leanne lee leo liam lily
    linda linh lisa logan louise luca lucas lucy luke lynette lynn mackenzie madeleine madison mahesh malcolm manoj
    marcus margaret maria marie marina mario martin mary maryam mateo matilda matthew maya megan mei melanie melissa
    michael michelle miguel minh miriam mitchell mohammad mohammed mohan molly monica muhammad nadia naomi natalie
    natasha nathan neha neil nguyet nicholas nicole nigel nikhil nina noah noel norman olivia oliver omar oscar owen
    pamela patricia patrick paul paula pauline pedro peter philip phillip phuong pradeep priya rachel rahul raj rajesh
    ramesh ravi raymond rebecca renee ricardo richard riley rita robert robyn rodney roger rohan ronald rosemary ross
    ruby russell ruth ryan sabrina sally samantha samuel sandra sanjay sara sarah savannah scott sean sebastian shane
    sharon shaun shirley simon simone sofia sonia sophia sophie stefan stella stephanie stephen steve steven stuart
    sunil suresh susan suzanne tamara tania tanya tara teresa tessa thanh theresa thomas tim timothy tina toby tom tony
    tracey trevor tristan tuan tyler usha vanessa veronica victoria vijay vikram vincent virginia vivian walter wayne
    wei wendy william xavier yasmin yolanda yuki yusuf yvonne zachary zahra zara zoe
    """.split()
)

# Only used for ordinary writing, where a capital letter is the only clue.
MORE = GIVEN | frozenset(
    """
    amara amina anders anjana anton arun asha astrid bao beatriz bilal bjorn chamara chaminda chathura daisuke
    dilani dilini dilshan dinesh eleni elif emeka enrique fatou fernanda gayan giulia hana hans harini haruto
    hiroshi ines ingrid iris isuru jamal janaka javier jiho joaquin jorge kamal kasun katarina keiko kemal klaus
    lahiru lakmal lars leila lena lin luis malik manel mariam marta matteo mehmet min mustafa nadeesha nasser
    nimal nimali niroshan nuno nuwan olga oluwaseun paolo pavel pierre pradeepa prasad quentin rafael ranil
    rashid renuka rohit roshan ruwan sachini saman samira sandun sanjeewa santiago sergei shanika sipho sunethra
    supun sven tariq thabo tharindu tharushi thilini thushari tomasz trent udara ulrich ursula wasantha yan yara
    yohan zainab
    """.split()
)
