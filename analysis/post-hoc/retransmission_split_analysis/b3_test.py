import pandas as pd

d = pd.read_csv('post-hoc/retransmission_split_analysis/stream_flags.csv')
d = d[d.network == 'B3']
print(d.groupby('kem').stream_span_ms.quantile([.93,.94,.95,.96,.97]).unstack().round())