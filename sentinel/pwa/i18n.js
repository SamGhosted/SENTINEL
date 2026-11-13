// UI strings. Arabic is included to exercise right-to-left layouts.
export const STRINGS = {
  fr: {
    skip: 'Aller au contenu', emergency_on: 'Mode urgence', emergency_off: 'Quitter le mode urgence', language: 'Langue',
    numbers: "Numéros d'urgence", numbers_hint: 'Les consignes officielles priment toujours.', call: 'Appeler',
    alerts: 'Alertes',
    alerts_failclosed: "Ce navigateur ne peut pas vérifier la signature des alertes : aucune n'y est affichée comme officielle. Utilisez l'application mobile ou les canaux officiels (FR-Alert, radio).",
    kit: "Mon kit d'urgence", kit_hint: 'Enregistré seulement sur cet appareil.', kit_add_label: 'Ajouter un élément', add: 'Ajouter', remove: 'Retirer',
    eye: 'Autour de moi (EYE)', eye_hint: 'Événements, jamais des personnes. Chaque information indique sa source, sa fiabilité et sa date.',
    official: 'Officiel', modelled: 'Estimation', unverified: 'Non vérifié', source: 'Source', ago: 'il y a {n} min',
    pack_date: 'Données du pays mises à jour le {d}',
    default_kit: ['Eau (2 L par personne et par jour)', 'Lampe et piles', 'Radio à piles', 'Trousse de secours', 'Copies des papiers'],
  },
  en: {
    skip: 'Skip to content', emergency_on: 'Emergency mode', emergency_off: 'Leave emergency mode', language: 'Language',
    numbers: 'Emergency numbers', numbers_hint: 'Official instructions always prevail.', call: 'Call',
    alerts: 'Alerts',
    alerts_failclosed: 'This browser cannot verify alert signatures: none is shown here as official. Use the mobile app or official channels (emergency broadcasts, radio).',
    kit: 'My emergency kit', kit_hint: 'Stored on this device only.', kit_add_label: 'Add an item', add: 'Add', remove: 'Remove',
    eye: 'Around me (EYE)', eye_hint: 'Events, never people. Each item shows its source, reliability and date.',
    official: 'Official', modelled: 'Estimate', unverified: 'Unverified', source: 'Source', ago: '{n} min ago',
    pack_date: 'Country data updated on {d}',
    default_kit: ['Water (2 L per person per day)', 'Torch and batteries', 'Battery radio', 'First-aid kit', 'Copies of documents'],
  },
  ar: {
    skip: 'انتقل إلى المحتوى', emergency_on: 'وضع الطوارئ', emergency_off: 'الخروج من وضع الطوارئ', language: 'اللغة',
    numbers: 'أرقام الطوارئ', numbers_hint: 'التعليمات الرسمية لها الأولوية دائمًا.', call: 'اتصال',
    alerts: 'التنبيهات',
    alerts_failclosed: 'لا يستطيع هذا المتصفح التحقق من توقيع التنبيهات: لا يُعرض أي تنبيه هنا على أنه رسمي. استخدم التطبيق أو القنوات الرسمية.',
    kit: 'حقيبة الطوارئ', kit_hint: 'محفوظة على هذا الجهاز فقط.', kit_add_label: 'إضافة عنصر', add: 'إضافة', remove: 'حذف',
    eye: 'من حولي (EYE)', eye_hint: 'أحداث وليس أشخاصًا. تُظهر كل معلومة مصدرها وموثوقيتها وتاريخها.',
    official: 'رسمي', modelled: 'تقدير', unverified: 'غير موثّق', source: 'المصدر', ago: 'منذ {n} دقيقة',
    pack_date: 'تم تحديث بيانات البلد في {d}',
    default_kit: ['ماء (2 لتر للشخص يوميًا)', 'مصباح وبطاريات', 'راديو بالبطارية', 'حقيبة إسعافات أولية', 'نسخ من الوثائق'],
  },
};
export const RTL = new Set(['ar']);
