# Ручная разметка ATT&CK (100 сессий)

`manual_labels.csv`: `session, annotator_1, annotator_2, gold` — ID техник через `;`.

* Сейчас файл создан генератором mock-данных (два симулированных разметчика с шумом 4% и 8%).
* Для реальных данных: `python -m mitre.sample_for_labeling` → `to_label.csv` (100 случайных сессий, seed 42).
  Студент А заполняет `annotator_1`, студент Б — `annotator_2` **независимо**, затем вместе
  согласуют `gold`. Сохраните как `manual_labels.csv` и запустите `python -m mitre.evaluate`.
* Допустимые ID — словарь `mitre/rules.py::TECHNIQUES`.
