import {
  DEFAULT_STORE_SETTINGS,
  type BlogRecord,
  type OrderRecord,
  type ProductRecord,
  type StoreSettingsRecord,
} from './security.ts';

export interface ServerStoreState {
  whatsappNumber: string;
  storeSettings: StoreSettingsRecord;
  products: ProductRecord[];
  blogs: BlogRecord[];
  recentOrders: OrderRecord[];
}

export function createInitialStoreState(): ServerStoreState {
  return {
    whatsappNumber: '923001234567',
    storeSettings: {
      visibility: { ...DEFAULT_STORE_SETTINGS.visibility },
      branding: { ...DEFAULT_STORE_SETTINGS.branding },
    },
    products: [
      {
        id: 'med-anafen-500',
        name: 'Anafen Analgesic 500mg',
        nameAr: 'مسكن أنافين 500 ملغ',
        category: 'Pain Relief',
        price: 'AED 45.00',
        imageUrl: '/src/assets/images/med_pain_relief_1794931981305.jpg',
        description:
          'Fast-acting analgesic tablets (20 count blister pack) for headache, fever, and muscle discomfort.',
        descriptionAr:
          'أقراص مسكنة سريعة المفعول (20 قرصاً) لتخفيف الصداع والحمى وآلام العضلات.',
        hidden: false,
      },
      {
        id: 'med-vitc-zinc',
        name: 'Vitamin C & Zinc 500mg',
        nameAr: 'فيتامين سي والزنك 500 ملغ',
        category: 'Vitamins & Immunity',
        price: 'AED 65.00',
        imageUrl: '/src/assets/images/med_vitamin_c_1794931980816.jpg',
        description:
          'Daily immune support amber glass formula with 500mg Vitamin C and 15mg chelated Zinc (120 capsules).',
        descriptionAr:
          'تركيبة يومية لدعم المناعة تحتوي على 500 ملغ فيتامين سي و15 ملغ زنك (120 كبسولة).',
        hidden: false,
      },
      {
        id: 'med-respira-syrup',
        name: 'Respira Cough & Congestion Syrup',
        nameAr: 'شراب ريسبايرا للسعال والاحتقان',
        category: 'Respiratory',
        price: 'AED 54.00',
        imageUrl: '/src/assets/images/med_cough_syrup_1794931981432.jpg',
        description:
          'Alcohol-free non-drowsy honey and eucalyptus elixir (200ml) with graduated dosing cap.',
        descriptionAr:
          'شراب خالٍ من الكحول بالعسل والأوكالبتوس لا يسبب النعاس (200 مل) مع غطاء معايرة.',
        hidden: false,
      },
      {
        id: 'med-vitalguard-kit',
        name: 'Vital Guard Antiseptic & Gauze Kit',
        nameAr: 'طقم فايتال جارد المطهر والشاش الطبي',
        category: 'First Aid',
        price: 'AED 60.00',
        imageUrl: '/src/assets/images/med_first_aid_antiseptic_1794931982187.jpg',
        description:
          'Benzalkonium chloride wound spray (120ml) paired with 12 individually wrapped sterile cotton gauze pads.',
        descriptionAr:
          'بخاخ مطهر للجروح (120 مل) مع 12 قطعة شاش قطني معقم ومغلف بشكل فردي.',
        hidden: false,
      },
      {
        id: 'med-clinicare-thermometer',
        name: 'Clinicare Infrared Thermometer',
        nameAr: 'ميزان حرارة كلينيكير بالأشعة تحت الحمراء',
        category: 'Diagnostics',
        price: 'AED 125.00',
        imageUrl: '/src/assets/images/med_digital_thermometer_1794931981977.jpg',
        description:
          'Non-contact clinical forehead thermometer with 1-second digital readout and 32-reading memory.',
        descriptionAr:
          'جهاز قياس حرارة الجبهة عن بُعد بقراءة رقمية خلال ثانية واحدة وذاكرة لـ 32 قراءة.',
        hidden: false,
      },
      {
        id: 'med-aeriston-allergy',
        name: 'Aeriston 24HR Allergy Relief',
        nameAr: 'أيريستون لتخفيف الحساسية 24 ساعة',
        category: 'Allergy Care',
        price: 'AED 72.00',
        imageUrl: '/src/assets/images/med_allergy_relief_1794931982156.jpg',
        description:
          'Fexofenadine HCl 180mg once-daily non-drowsy tablets (30 count) for indoor and seasonal allergies.',
        descriptionAr:
          'أقراص فيكسوفينادين 180 ملغ مرة واحدة يومياً لا تسبب النعاس للحساسية الموسمية (30 قرصاً).',
        hidden: false,
      },
    ],
    blogs: [
      {
        id: 'blog-dubai-headache-fever-guide',
        slug: 'fast-headache-fever-relief-guide-dubai',
        title: 'Fast Relief for Headache & Fever in Dubai: Pharmacist Dosing Guide',
        titleAr: 'دليل الصيدلي لتخفيف الصداع والحمى بسرعة في دبي',
        category: 'Pain & Fever',
        author: 'CareVault Clinical Desk',
        metaDescription:
          'Learn how to safely treat tension headaches, heat-related fatigue, and mild fever in Dubai with pharmacist-verified 500mg analgesic guidance.',
        keywords:
          'headache relief dubai, fever medicine uae, online pharmacy dubai, buy analgesic whatsapp',
        coverImage: '/src/assets/images/med_pain_relief_1794931981305.jpg',
        content:
          'Dehydration, intense air-conditioning shifts, and long workdays in Dubai are among the most frequent triggers of tension headaches and low-grade fever.\n\n## When to Use Fast-Acting 500mg Analgesics\n- Take tablets with a full glass of water and stay hydrated throughout the day.\n- Follow the labeled dosing interval and never exceed the maximum daily limit.\n- Avoid combining multiple cold or flu remedies that contain the same active ingredient.\n\n## Fast WhatsApp Pharmacy Support\nIf you are unsure about dosage or interactions with existing prescriptions, tap Consult Pharmacist or order directly via WhatsApp for same-day courier dispatch across Dubai.',
        contentAr:
          'يُعد الجفاف وتغير درجات الحرارة بين الطقس الحار والتكييف من أكثر أسباب الصداع والإرهاق شيوعاً في دبي. ينصح الصيادلة بشرب كمية كافية من الماء والالتزام بالجرعة المحددة لمسكنات 500 ملغ، مع إمكانية استشارة الصيدلي والطلب مباشرة عبر واتساب لتوصيل سريع في نفس اليوم.',
        linkedProductId: 'med-anafen-500',
        published: true,
        publishedAt: '2026-11-10',
      },
      {
        id: 'blog-vitamin-c-zinc-immunity-uae',
        slug: 'vitamin-c-and-zinc-daily-immunity-uae',
        title:
          'Boosting Daily Immunity in the UAE: Why Vitamin C & Zinc Work Better Together',
        titleAr:
          'تعزيز المناعة اليومية في الإمارات: لماذا يعمل فيتامين سي والزنك معاً بفعالية أكبر',
        category: 'Immunity & Wellness',
        author: 'Dr. Nadia Al-Mansoori, PharmD',
        metaDescription:
          'Discover why pharmacists recommend pairing 500mg Vitamin C with chelated Zinc for year-round immune resilience, travel recovery, and busy UAE schedules.',
        keywords:
          'vitamin c zinc dubai, immune support supplements uae, buy vitamins online dubai',
        coverImage: '/src/assets/images/med_vitamin_c_1794931980816.jpg',
        content:
          'Maintaining steady micronutrient levels helps your immune cells respond quickly during seasonal weather transitions and frequent air travel.\n\n## Why Chelated Zinc Matters\n- Vitamin C supports white blood cell activity and antioxidant defense.\n- Chelated Zinc offers gentler stomach absorption compared to standard zinc oxide.\n- Taking your capsule with breakfast improves daily consistency and bioavailability.\n\n## Verified Clinical Storage\nAlways choose amber-glass or UV-shielded supplements stored at controlled pharmacy temperatures for full potency.',
        contentAr:
          'يساعد الجمع بين 500 ملغ من فيتامين سي والزنك المخلّب على دعم المناعة اليومية وسرعة التعافي أثناء السفر وتغير الفصول في الإمارات. يُفضل تناوله مع وجبة الإفطار لضمان أفضل امتصاص.',
        linkedProductId: 'med-vitc-zinc',
        published: true,
        publishedAt: '2026-11-14',
      },
      {
        id: 'blog-seasonal-dust-allergy-dubai',
        slug: 'non-drowsy-dust-allergy-relief-dubai',
        title: 'Managing Dust & Seasonal Allergies in Dubai Without Daytime Drowsiness',
        titleAr: 'التعامل مع حساسية الغبار الموسمية في دبي دون الشعور بالنعاس',
        category: 'Allergy & Respiratory',
        author: 'CareVault Clinical Desk',
        metaDescription:
          'Practical pharmacist tips to reduce sneezing, itchy eyes, and nasal congestion during Dubai dust weather using once-daily non-drowsy antihistamines.',
        keywords:
          'allergy medicine dubai, non drowsy antihistamine uae, dust allergy relief dubai',
        coverImage: '/src/assets/images/med_allergy_relief_1794931982156.jpg',
        content:
          'Fine desert dust and indoor AC vents can trigger persistent sneezing, watery eyes, and sinus irritation even when you spend most of the day indoors.\n\n## Smart Daily Prevention Habits\n- Rinse nasal passages with sterile saline after outdoor exposure.\n- Clean AC filters regularly and keep bedroom windows sealed during windy days.\n- Choose a second-generation 24-hour non-drowsy antihistamine so you stay alert while driving or working.\n\n## Need Same-Day Relief?\nOrder verified 24-hour allergy relief tablets directly on WhatsApp and get counter confirmation in minutes.',
        contentAr:
          'قد يسبب الغبار الموسمي وهواء التكييف عطاساً مستمراً واحتقاناً في الأنف. اختيار مضاد هيستامين يومي لا يسبب النعاس مع تنظيف فلاتر التكييف يمنحك راحة طوال اليوم في دبي.',
        linkedProductId: 'med-aeriston-allergy',
        published: true,
        publishedAt: '2026-11-18',
      },
    ],
    recentOrders: [],
  };
}
