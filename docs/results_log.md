Results before adding new features

Random Forest: accuracy 89.7%, precision 75.3%, recall 80.3%, F1 77.7%

XGBoost (first run): accuracy 90.9%, precision 88.9%, recall 67.6%, F1 76.8%

XGBoost (after class weighting): accuracy 87.9%, precision 68.9%, recall 84.1%, F1 75.8%





Experiment 3: 27 features (6 new), XGBoost class weighted

Random Forest: accuracy 90.5%, precision 77.8%, recall 80.7%, F1 79.2%

XGBoost (class weighted): accuracy 88.8%, precision 70.8%, recall 85.1%, F1 77.3%

New features: URL entropy, digits and hyphens in the domain, percent encoding, path depth, brand name in the subdomain.