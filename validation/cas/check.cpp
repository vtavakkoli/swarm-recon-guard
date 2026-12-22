// Second implementation. Read the uncompressed sequences from stdin.
// Usage: gzip -dc sequences.tsv.gz | ./check prefixes.tsv trials.csv
#include <algorithm>
#include <cmath>
#include <fstream>
#include <iostream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <vector>
#include <map>
#include <set>
using namespace std;

void require(bool ok, const string& msg) {
    if (!ok) throw runtime_error(msg);
}
int main(int argc, char **argv) try {
    require(argc==3, "Expected prefix and decision files");
    ifstream peaks(argv[1]), trials(argv[2]);
    string line, row, header;
    getline(peaks,header);
    getline(trials,header);
    size_t runs=0, checks=0, crossings=0;
    set<string> ids;
    long double worst=0;
    while(getline(cin,line)){
        istringstream input(line);
        string name;
        input >> name;
        require(ids.insert(name).second, "Duplicate "+name);
        vector<int> all;
        int x;
        while(input>>x) all.push_back(x);
        int n=static_cast<int>(all.size());
        require(n==10 || n==100 || n==1000, name+" length");
        vector<int> looks;
        for(int p=16;p<n;p*=2) looks.push_back(p);
        looks.push_back(n);
        int first=0, early=0, last=0, plain=0;
        for(int stop:looks){
            set<int> keys(all.begin(),all.begin()+stop);
            long double a=-numeric_limits<long double>::infinity(), b=a;
            if(keys.size()>=8){
                long double m=keys.size()-1, mu=(*keys.rbegin()-*keys.begin())/m;
                long double ss=0, equal=0;
                map<int,int> histogram;
                int prev=*keys.begin();
                for(auto it=next(keys.begin());it!=keys.end();++it){
                    int gap=*it-prev;
                    ss+=(gap-mu)*(gap-mu);
                    equal+=histogram[gap]++;
                    prev=*it;
                }
                const long double q=equal/(m*(m-1)/2);
                a=sqrtl(m)*(1-ss/(m*mu*mu));
                b=a-2*sqrtl(m)*q/(1+q);
            }
            require(bool(getline(peaks,row)),name+" missing prefix");
            istringstream out(row);
            string id,raw,cas;
            int look;
            size_t distinct;
            require(bool(out>>id>>look>>distinct>>raw>>cas) && id==name && look==stop
                    && distinct==keys.size(),name+" prefix identity");
            auto check=[&](long double ref,string actual,long double cutoff){
                long double v=stod(actual);
                require((ref>cutoff)==(v>cutoff),name+" crossing");
                if(!isfinite(ref)){ require(ref==v,name+" eligibility"); return; }
                long double delta=fabsl(v-ref);
                require(delta<=1e-9L+1e-12L*fabsl(ref),name+" numeric discrepancy");
                worst=max(worst,delta);
            };
            // The unadjusted reference is the binary64 value sqrt(999).
            const long double raw_cut=static_cast<double>(31.606961258558215);
            const long double cut=static_cast<double>(5.573983648870157);
            check(static_cast<double>(a),raw,raw_cut);
            check(b,cas,cut);
            if(static_cast<double>(a)>raw_cut) plain=1;
            if(b>cut){
                if(!first) first=stop;
                if(stop==n) last=1;
                else early=1;
            }
            ++checks;
        }
        ostringstream want;
        want<<name<<","<<(first!=0)<<","<<early<<","<<last<<","<<plain<<","<<first;
        require(bool(getline(trials,row)) && row==want.str(), name+" trial decision");
        runs++;
        if(first) crossings++;
    }
    require(!getline(trials,row) && !getline(peaks,row),"Extra rows");
    require(runs==26400 && checks==105600,"Incomplete study");
    cout<<"C++ verified "<<runs<<" trials and "<<checks<<" prefixes. "
        <<"CAS crossings including controls = "<<crossings<<". Largest absolute error = "<<worst<<"\n";
    return 0;
} catch(const exception& e) { cerr<<e.what()<<"\n"; return 1; }
